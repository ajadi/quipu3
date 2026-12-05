package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloSealReceipt contains accounting metadata only, never source contents.
type SoloSealReceipt = domain.SoloSealReceipt

func (s *Store) SealSoloSession(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionSealArguments, admission scopepolicy.Admission) (SoloSealReceipt, error) {
	return s.sealSoloSession(ctx, principal, binding, "", selector, commandID, args, admission, nil)
}
func (s *Store) SealSoloClientSession(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionSealArguments, admission scopepolicy.Admission) (SoloSealReceipt, error) {
	return s.sealSoloSession(ctx, "", "", token, selector, commandID, args, admission, nil)
}

// soloSealBudget is the request budget of session.seal (solo-operations-v1,
// request deadline: other requests retain their 10-second profile). A variable
// only so that a test can inject a short one.
var soloSealBudget = domain.SoloRequestBudget

// Delivery callbacks run under the authority fence and must publish atomically
// before their context deadline. They must not reenter Store or retain a receipt
// for later publication.
func (s *Store) DeliverSoloSessionSeal(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionSealArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloSealReceipt) error) error {
	if publish == nil {
		return domain.Invalid("a Solo publication sink is required")
	}
	_, err := s.sealSoloSession(ctx, principal, binding, "", selector, commandID, args, admission, publish)
	return err
}

func (s *Store) DeliverSoloClientSessionSeal(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionSealArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloSealReceipt) error) error {
	if publish == nil {
		return domain.Invalid("a Solo publication sink is required")
	}
	_, err := s.sealSoloSession(ctx, "", "", token, selector, commandID, args, admission, publish)
	return err
}

func (s *Store) sealSoloSession(parent context.Context, principal, binding, token string, selector scopepolicy.Selector, commandID string, args domain.SoloSessionSealArguments, admission scopepolicy.Admission, publish func(context.Context, domain.SoloSealReceipt) error) (_ SoloSealReceipt, sealErr error) {
	var zero SoloSealReceipt
	ctx := parent
	if domain.ValidateSoloID(commandID) != nil || domain.ValidateSoloID(args.SessionID) != nil || token == "" && (!scopepolicy.Text(principal) || !scopepolicy.Text(binding) || len(binding) > 128) {
		return zero, domain.Invalid("invalid Solo seal identity")
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	budgetEnd := time.Now().Add(soloSealBudget)
	ctx, cancel := context.WithDeadlineCause(ctx, budgetEnd, domain.ErrSoloRequestBudget)
	defer cancel()
	// Before the commit, a budget that ran out is an unfinished check, not a
	// damaged session: nothing was written. After it the seal is durable and a
	// retry replays it, so that claim would be false and the error stays as is.
	committed := false
	defer func() {
		if !committed {
			sealErr = soloBudgetExhausted(parent, ctx, budgetEnd, sealErr, soloCoverageBudgetMessage)
		}
	}()
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	owner := soloIntakeAdmission{id: args.SessionID, principal: principal, binding: binding, token: token, selector: selector}
	if err = owner.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	original := owner
	fence := func() error {
		fresh := original
		if e := fresh.prepare(ctx, s, tx); e != nil {
			return e
		}
		if fresh.epoch != original.epoch || fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || !reflect.DeepEqual(fresh.grant, original.grant) {
			return domain.Fail("conflict", "Solo seal authority changed")
		}
		return nil
	}
	finish := func(result SoloSealReceipt) (SoloSealReceipt, error) {
		if e := tx.Commit(); e != nil {
			return zero, e
		}
		committed = true
		if publish == nil {
			return result, nil
		}
		// A successful commit is not publication authority: refresh expiry and
		// the complete source closure after commit, while retaining the lock.
		read, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if e != nil {
			return zero, e
		}
		defer read.Rollback()
		fresh := original
		if e = fresh.prepare(ctx, s, read); e != nil {
			return zero, e
		}
		if fresh.epoch != original.epoch || fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || !reflect.DeepEqual(fresh.grant, original.grant) {
			return zero, domain.Fail("conflict", "Solo seal publication authority changed")
		}
		if _, _, _, _, e = s.soloSealCoverage(ctx, read, fresh, result.AdmissionCutoff, &fresh.expiresAt); e != nil {
			return zero, e
		}
		deadline := original.expiresAt
		if fresh.expiresAt.Before(deadline) {
			deadline = fresh.expiresAt
		}
		work, stop := context.WithDeadline(ctx, deadline)
		defer stop()
		if e = work.Err(); e != nil {
			return zero, e
		}
		if !time.Now().Before(deadline) {
			return zero, context.DeadlineExceeded
		}
		if e = read.Commit(); e != nil {
			return zero, e
		}
		if e = publish(work, result); e != nil {
			return zero, e
		}
		if e = work.Err(); e != nil {
			return zero, e
		}
		if !time.Now().Before(deadline) {
			return zero, context.DeadlineExceeded
		}
		return result, nil
	}
	admit := func(v any) error {
		if e := fence(); e != nil {
			return e
		}
		if e := admitAuthorization(ctx, admission, v); e != nil {
			return e
		}
		return fence()
	}
	now := time.Now().UTC().UnixMicro()
	request, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, map[string]any{"version": domain.SoloOperationsVersion, "operation": "session.seal", "selector": selector, "arguments": args, "command_id": commandID})
	if err != nil {
		return zero, err
	}
	var op, digest, p, k, b, project string
	err = tx.QueryRowContext(ctx, `SELECT operation,request_digest,principal,binding_kind,binding_id,project_scope FROM solo_commands WHERE command_id=?`, commandID).Scan(&op, &digest, &p, &k, &b, &project)
	existing := err == nil
	if existing && (op != "session.seal" || digest != request.Digest || p != owner.principal || k != owner.kind || b != owner.binding || project != selector.CurrentProject) {
		return zero, domain.Fail("conflict", "Solo command identity is already bound")
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if existing {
		if err = s.soloSealCommandProof(ctx, tx, original, commandID, request.Digest); err != nil {
			return zero, err
		}
	}
	var revision int
	var phase string
	var cutoff sql.NullInt64
	var phaseCommand string
	if err = tx.QueryRowContext(ctx, `SELECT revision,phase,admission_cutoff,command_id FROM solo_session_phases WHERE session_id=? ORDER BY revision DESC LIMIT 1`, args.SessionID).Scan(&revision, &phase, &cutoff, &phaseCommand); err != nil {
		return zero, err
	}
	if phase != "active" && phaseCommand != commandID {
		return zero, domain.Fail("conflict", "session seal already belongs to another command")
	}
	if phase == "active" && (revision != 1 || cutoff.Valid) || phase == "sealing" && (revision != 2 || !cutoff.Valid || !existing) || phase == "sealed" && (revision != 3 || !cutoff.Valid || !existing) || phase != "active" && phase != "sealing" && phase != "sealed" {
		return zero, domain.Fail("integrity_failure", "Solo seal phase proof is damaged")
	}
	if phase != "active" {
		var lastState string
		if err = tx.QueryRowContext(ctx, `SELECT state FROM solo_command_steps WHERE command_id=? ORDER BY step DESC LIMIT 1`, commandID).Scan(&lastState); err != nil || phase == "sealed" && lastState != "complete" || phase == "sealing" && lastState != "running" {
			return zero, domain.Fail("integrity_failure", "Solo seal command state disagrees with phase")
		}
	}
	if phase == "active" {
		if existing {
			return zero, domain.Fail("integrity_failure", "seal command lacks its cutoff")
		}
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=?`, args.SessionID).Scan(&cutoff.Int64); err != nil {
			return zero, err
		}
	}
	result := SoloSealReceipt{CommandID: commandID, SessionID: args.SessionID, Phase: "sealing", AdmissionCutoff: cutoff.Int64, Pending: []soloConsumerRoot{}}
	count, manifest, pending, pendingCount, err := s.soloSealCoverage(ctx, tx, original, cutoff.Int64, &original.expiresAt)
	if err != nil {
		return zero, err
	}
	result.EffectCount, result.Pending, result.PendingCount = count, pending, pendingCount
	if pendingCount == 0 {
		result.Phase = "sealed"
		result.EffectsDigest = manifest
	}
	// Only a new running command consumes unfinished capacity. Exact retries and
	// a seal that completes in this transaction do not reserve another slot.
	if !existing && pendingCount > 0 {
		var ownerPending, storePending int
		err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(c.principal=?),0),count(*) FROM solo_commands c JOIN solo_command_steps z ON z.command_id=c.command_id WHERE z.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id) AND z.state NOT IN ('complete','failed')`, owner.principal).Scan(&ownerPending, &storePending)
		if err != nil {
			return zero, err
		}
		if ownerPending >= 1000 || storePending >= 10000 {
			return zero, domain.Fail("quota_exceeded", "Solo unfinished command limit reached")
		}
	}
	if phase == "sealed" {
		var oldCount int64
		var oldDigest string
		if err = tx.QueryRowContext(ctx, `SELECT effect_count,effects_digest FROM solo_session_phases WHERE session_id=? AND revision=3`, args.SessionID).Scan(&oldCount, &oldDigest); err != nil {
			return zero, err
		}
		if result.Phase != "sealed" || oldCount != count || oldDigest != manifest {
			return zero, domain.Fail("integrity_failure", "sealed session manifest changed")
		}
		if err = fence(); err != nil {
			return zero, err
		}
		return finish(result)
	}
	var grantID, grantRevision any
	if owner.kind == "client" {
		grantID, grantRevision = owner.grant.ID, owner.grant.Revision
	}
	command := map[string]any{"command_id": commandID, "operation": "session.seal", "core_id": s.identity, "principal": owner.principal, "binding_kind": owner.kind, "binding_id": owner.binding, "project_scope": selector.CurrentProject, "request_digest": request.Digest, "request_payload_id": request.ID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": owner.epoch, "admitted_at": now}
	if !existing {
		if err = admit(request); err != nil {
			return zero, err
		}
		if err = admit(command); err != nil {
			return zero, err
		}
		if err = insertSoloPayload(ctx, tx, request); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,'session.seal',?,?,?,?,?,?)`, commandID, s.identity, owner.principal, owner.kind, owner.binding, selector.CurrentProject, request.Digest, request.ID, grantID, grantRevision, owner.epoch, now); err != nil {
			return zero, err
		}
	}
	if phase == "active" {
		v := map[string]any{"session_id": args.SessionID, "revision": 2, "phase": "sealing", "admission_cutoff": cutoff.Int64, "command_id": commandID, "occurred_at": now}
		if err = admit(v); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_phases(session_id,revision,phase,admission_cutoff,occurred_at,command_id) VALUES(?,2,'sealing',?,?,?)`, args.SessionID, cutoff.Int64, now, commandID); err != nil {
			return zero, err
		}
	}
	if result.Phase == "sealed" {
		v := map[string]any{"session_id": args.SessionID, "revision": 3, "phase": "sealed", "admission_cutoff": cutoff.Int64, "effect_count": count, "effects_digest": manifest, "command_id": commandID, "occurred_at": now}
		if err = admit(v); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_phases VALUES(?,3,'sealed',?,?,?,?,?)`, args.SessionID, cutoff.Int64, count, manifest, now, commandID); err != nil {
			return zero, err
		}
	}
	payload, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, result)
	if err != nil {
		return zero, err
	}
	post, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, result)
	if err != nil {
		return zero, err
	}
	step := 1
	var previous any
	if existing {
		var lastDigest, state string
		if err = tx.QueryRowContext(ctx, `SELECT step,step_digest,state FROM solo_command_steps WHERE command_id=? ORDER BY step DESC LIMIT 1`, commandID).Scan(&step, &lastDigest, &state); err != nil {
			return zero, err
		}
		if state == "complete" || state == "failed" {
			return zero, domain.Fail("integrity_failure", "seal command state disagrees with phase")
		}
		step++
		previous = lastDigest
	}
	state := "running"
	if result.Phase == "sealed" {
		state = "complete"
	}
	metadata := map[string]any{"command_id": commandID, "step": step, "previous_digest": previous, "state": state, "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": post.ID, "result_payload_id": payload.ID, "occurred_at": now}
	raw, _ := json.Marshal(metadata)
	stepDigest := soloDigest(raw)
	metadata["step_digest"] = stepDigest
	for _, v := range []any{payload, post, metadata} {
		if err = admit(v); err != nil {
			return zero, err
		}
	}
	for _, v := range []soloPayload{payload, post} {
		if err = insertSoloPayload(ctx, tx, v); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps(command_id,step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at) VALUES(?,?,?,?,?,1,?,?,?,?)`, commandID, step, previous, stepDigest, state, owner.epoch, post.ID, payload.ID, now); err != nil {
		return zero, err
	}
	if !existing {
		if err = admit(map[string]any{"command_id": commandID, "initial_step": 1}); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, commandID); err != nil {
			return zero, err
		}
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return finish(result)
}

const (
	soloCoverageDamaged       = "Solo session coverage is incomplete or damaged"
	soloCoverageBudgetMessage = "Solo session coverage did not finish within its 10 s time budget; nothing was written, the session is unchanged and still active, and this is not damage. Withdraw its memories with withdraw.preview and explicit targets (up to 32 per call), or save fewer memories per session"
)

// soloSealCoverage verifies the immutable accounting graph, independently of
// the insertion triggers. A missing row is damaged coverage, not zero effects.
// A check that did not finish because its context ended is not damaged
// coverage: the proof failures below are only reported as such while the
// context is live. The context's own cause names the request budget
// (domain.ErrSoloRequestBudget); a caller's cancellation or an earlier grant
// deadline is returned as it is.
func (s *Store) soloSealCoverage(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, cutoff int64, publicationExpiry ...*time.Time) (int64, string, []soloConsumerRoot, int64, error) {
	count, digest, pending, pendingCount, err := s.soloSealCoverageChecks(ctx, tx, owner, cutoff, publicationExpiry...)
	if err != nil && ctx.Err() != nil {
		var typed *domain.Error
		if !errors.As(err, &typed) || typed.Code == "integrity_failure" && typed.Message == soloCoverageDamaged {
			if errors.Is(context.Cause(ctx), domain.ErrSoloRequestBudget) {
				err = errors.Join(domain.Fail("not_available", soloCoverageBudgetMessage), ctx.Err())
			} else {
				err = ctx.Err()
			}
		}
	}
	return count, digest, pending, pendingCount, err
}

func (s *Store) soloSealCoverageChecks(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, cutoff int64, publicationExpiry ...*time.Time) (int64, string, []soloConsumerRoot, int64, error) {
	fail := func() (int64, string, []soloConsumerRoot, int64, error) {
		return 0, "", nil, 0, domain.Fail("integrity_failure", soloCoverageDamaged)
	}
	type admitted struct {
		id, kind, origin, payload, digest string
		ordinal, epoch, at, count         int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.admission_id,a.ordinal,a.origin_kind,a.origin_id,a.origin_payload_id,a.consumers_digest,a.policy_epoch,a.admitted_at,z.root_consumer_count FROM solo_session_admissions a LEFT JOIN solo_session_admission_seals z USING(admission_id) WHERE a.session_id=? ORDER BY a.ordinal`, owner.id)
	if err != nil {
		return 0, "", nil, 0, err
	}
	admissions := []admitted{}
	for rows.Next() {
		var a admitted
		if err = rows.Scan(&a.id, &a.ordinal, &a.kind, &a.origin, &a.payload, &a.digest, &a.epoch, &a.at, &a.count); err != nil {
			rows.Close()
			return fail()
		}
		admissions = append(admissions, a)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, "", nil, 0, err
	}
	if int64(len(admissions)) != cutoff {
		return fail()
	}
	byID := map[string]admitted{}
	pending := []soloConsumerRoot{}
	var pendingCount int64
	for i, a := range admissions {
		if a.ordinal != int64(i+1) {
			return fail()
		}
		byID[a.id] = a
		var sealedDigest string
		if err = tx.QueryRowContext(ctx, `SELECT consumers_digest FROM solo_session_admission_seals WHERE admission_id=?`, a.id).Scan(&sealedDigest); err != nil || sealedDigest != a.digest {
			return fail()
		}
		originDigest, _, proofErr := s.soloSealPayload(ctx, tx, owner, a.payload, a.epoch, publicationExpiry...)
		if proofErr != nil {
			return fail()
		}
		roots := []soloConsumerRoot{}
		type consumer struct {
			name, work                  string
			parent, result, receiptWork sql.NullString
			completed                   sql.NullInt64
		}
		consumers := []consumer{}
		rows, err = tx.QueryContext(ctx, `SELECT c.consumer,c.work_digest,c.parent_consumer,r.result_payload_id,r.work_digest,r.completed_at FROM solo_session_consumers c LEFT JOIN solo_session_consumer_receipts r USING(admission_id,consumer) WHERE c.admission_id=? ORDER BY c.consumer`, a.id)
		if err != nil {
			return 0, "", nil, 0, err
		}
		for rows.Next() {
			var c consumer
			if err = rows.Scan(&c.name, &c.work, &c.parent, &c.result, &c.receiptWork, &c.completed); err != nil {
				rows.Close()
				return fail()
			}
			consumers = append(consumers, c)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return 0, "", nil, 0, err
		}
		graph := map[string]consumer{}
		for _, c := range consumers {
			graph[c.name] = c
			if !c.parent.Valid {
				roots = append(roots, soloConsumerRoot{Consumer: c.name, Digest: c.work})
			}
		}
		rootBytes, _ := json.Marshal(roots)
		if len(roots) == 0 || int64(len(roots)) != a.count || soloDigest(rootBytes) != a.digest {
			return fail()
		}
		if a.kind == "direct" {
			encoded, _ := json.Marshal([]string{"solo-direct-work/v1", a.origin, originDigest, "direct"})
			if len(roots) != 1 || roots[0].Consumer != "direct" || roots[0].Digest != soloDigest(encoded) {
				return fail()
			}
		} else if a.kind == "intake" {
			var fingerprint string
			if err = tx.QueryRowContext(ctx, `SELECT fingerprint FROM intake_events WHERE receipt_id=?`, a.origin).Scan(&fingerprint); err != nil {
				return fail()
			}
			expected, _, e := soloIntakeRoots(a.origin, fingerprint)
			if e != nil || !reflect.DeepEqual(expected, roots) {
				return fail()
			}
		} else {
			return fail()
		}
		for _, c := range consumers {
			seen := map[string]bool{}
			node := c
			for node.parent.Valid {
				if seen[node.name] {
					return fail()
				}
				seen[node.name] = true
				var ok bool
				node, ok = graph[node.parent.String]
				if !ok {
					return fail()
				}
			}
			if !c.result.Valid {
				pendingCount++
				if len(pending) < 64 {
					pending = append(pending, soloConsumerRoot{Consumer: a.id + ":" + c.name, Digest: c.work})
				}
				continue
			}
			if c.receiptWork.String != c.work || !c.completed.Valid || c.completed.Int64 < a.at {
				return fail()
			}
			if _, _, err = s.soloSealPayload(ctx, tx, owner, c.result.String, a.epoch, publicationExpiry...); err != nil {
				return fail()
			}
		}
	}
	// Struct field order freezes the canonical manifest encoding; SQL order freezes
	// effect order. Source lists are already canonical and independently sealed.
	type effect struct {
		SessionID      string              `json:"session_id"`
		Ordinal        int64               `json:"ordinal"`
		AdmissionID    string              `json:"admission_id"`
		Consumer       string              `json:"consumer"`
		Kind           string              `json:"effect_kind"`
		Target         string              `json:"target_ref_id"`
		Revision       int64               `json:"target_revision"`
		OriginKind     string              `json:"origin_kind"`
		OriginID       string              `json:"origin_id"`
		OriginRevision int64               `json:"origin_revision"`
		Fields         string              `json:"exact_fields_payload_id"`
		Before         *string             `json:"before_payload_id"`
		After          string              `json:"after_payload_id"`
		BeforeDigest   *string             `json:"before_digest"`
		AfterDigest    string              `json:"after_digest"`
		Sources        []soloPayloadSource `json:"sources"`
		SourceCount    int64               `json:"source_count"`
		SourcesDigest  string              `json:"sources_digest"`
	}
	effects := []effect{}
	rows, err = tx.QueryContext(ctx, `SELECT e.session_id,e.ordinal,e.admission_id,e.consumer,e.effect_kind,e.target_ref_id,e.target_revision,e.origin_kind,e.origin_id,e.origin_revision,e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id,e.before_digest,e.after_digest,z.source_count,z.sources_digest FROM solo_session_effects e LEFT JOIN solo_effect_seals z USING(session_id,ordinal) WHERE e.session_id=? ORDER BY e.ordinal`, owner.id)
	if err != nil {
		return 0, "", nil, 0, err
	}
	for rows.Next() {
		var e effect
		if err = rows.Scan(&e.SessionID, &e.Ordinal, &e.AdmissionID, &e.Consumer, &e.Kind, &e.Target, &e.Revision, &e.OriginKind, &e.OriginID, &e.OriginRevision, &e.Fields, &e.Before, &e.After, &e.BeforeDigest, &e.AfterDigest, &e.SourceCount, &e.SourcesDigest); err != nil {
			rows.Close()
			return fail()
		}
		effects = append(effects, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, "", nil, 0, err
	}
	for i := range effects {
		e := &effects[i]
		a, ok := byID[e.AdmissionID]
		if !ok || e.Ordinal != int64(i+1) || a.kind != e.OriginKind || a.origin != e.OriginID || e.OriginRevision < 1 || e.Revision < 1 {
			return fail()
		}
		var enrolled int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_session_consumers WHERE admission_id=? AND consumer=?`, a.id, e.Consumer).Scan(&enrolled); err != nil || enrolled != 1 {
			return fail()
		}
		var target domain.SoloTarget
		if err = tx.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, e.Target).Scan(&target.Kind, &target.ID, &target.ProjectScope, &target.StateKind, &target.EntityID); err != nil || target.Validate() != nil {
			return fail()
		}
		union := map[soloPayloadSource]bool{}
		ids := []string{e.Fields, e.After}
		if e.Before != nil {
			ids = append(ids, *e.Before)
		} else if e.Kind != "create" || e.BeforeDigest != nil {
			return fail()
		}
		for _, id := range ids {
			digest, sources, x := s.soloSealPayload(ctx, tx, owner, id, a.epoch, publicationExpiry...)
			if x != nil {
				return fail()
			}
			if id == e.After && digest != e.AfterDigest || e.Before != nil && id == *e.Before && (e.BeforeDigest == nil || digest != *e.BeforeDigest) {
				return fail()
			}
			for _, source := range sources {
				union[source] = true
			}
		}
		e.Sources = []soloPayloadSource{}
		rows, err = tx.QueryContext(ctx, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role`, owner.id, e.Ordinal)
		if err != nil {
			return 0, "", nil, 0, err
		}
		for rows.Next() {
			var source soloPayloadSource
			if err = rows.Scan(&source.TargetRefID, &source.Revision, &source.Role); err != nil {
				rows.Close()
				return fail()
			}
			e.Sources = append(e.Sources, source)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return 0, "", nil, 0, err
		}
		raw, _ := json.Marshal(e.Sources)
		if int64(len(e.Sources)) != e.SourceCount || len(e.Sources) != len(union) || soloDigest(raw) != e.SourcesDigest {
			return fail()
		}
		for _, source := range e.Sources {
			if !union[source] {
				return fail()
			}
		}
	}
	raw, err := json.Marshal(struct {
		Version string   `json:"version"`
		Effects []effect `json:"effects"`
	}{"solo-session-effects/v1", effects})
	if err != nil {
		return fail()
	}
	if len(raw) > 256*1024 {
		// A valid session with more effects than one aggregate manifest holds
		// is a capacity limit, not damage: nothing was written, the session
		// stays active, and its memories can still be withdrawn by explicit
		// targets (solo-operations-v1, "Plain writes in a session").
		return 0, "", nil, 0, domain.Fail("quota_exceeded", "Solo session has more effects than one sealed manifest holds (256 KiB); withdraw its memories with explicit targets")
	}
	return int64(len(effects)), soloDigest(raw), pending, pendingCount, nil
}

func (s *Store) soloSealCommandProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, commandID, want string) error {
	bad := domain.Fail("integrity_failure", "Solo seal command proof is damaged")
	var id, operation string
	var epoch int64
	if err := tx.QueryRowContext(ctx, `SELECT request_payload_id,policy_epoch,operation FROM solo_commands WHERE command_id=?`, commandID).Scan(&id, &epoch, &operation); err != nil {
		return bad
	}
	digest, sources, err := s.soloSealPayload(ctx, tx, owner, id, epoch)
	if err != nil || digest != want || operation == "session.seal" && len(sources) != 0 {
		return bad
	}
	var initial int
	if err = tx.QueryRowContext(ctx, `SELECT step FROM solo_command_initial_steps WHERE command_id=?`, commandID).Scan(&initial); err != nil || initial != 1 {
		return bad
	}
	type step struct {
		n, cursor, epoch, at        int64
		previous                    sql.NullString
		digest, state, post, result string
	}
	steps := []step{}
	rows, err := tx.QueryContext(ctx, `SELECT step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? ORDER BY step`, commandID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var v step
		if err = rows.Scan(&v.n, &v.previous, &v.digest, &v.state, &v.cursor, &v.epoch, &v.post, &v.result, &v.at); err != nil {
			rows.Close()
			return bad
		}
		steps = append(steps, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(steps) == 0 {
		return bad
	}
	for i, v := range steps {
		var previous any
		if v.previous.Valid {
			previous = v.previous.String
		}
		raw, _ := json.Marshal(map[string]any{"command_id": commandID, "step": v.n, "previous_digest": previous, "state": v.state, "next_effect_ordinal": v.cursor, "policy_epoch": v.epoch, "postcondition_payload_id": v.post, "result_payload_id": v.result, "occurred_at": v.at})
		if v.n != int64(i+1) || soloDigest(raw) != v.digest || i == 0 && v.previous.Valid || i > 0 && (!v.previous.Valid || v.previous.String != steps[i-1].digest || steps[i-1].state != "running") {
			return bad
		}
		for _, id := range []string{v.post, v.result} {
			if _, sources, err = s.soloSealPayload(ctx, tx, owner, id, v.epoch); err != nil || operation == "session.seal" && len(sources) != 0 {
				return bad
			}
		}
	}
	return nil
}

// Logical and physical erasure are verified by retained receipt metadata. The
// Validate retained metadata and current source authority before hydrating any
// content. Erased receipts retain accounting, never access to erased content.
func (s *Store) soloSealPayload(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, epoch int64, publicationExpiry ...*time.Time) (string, []soloPayloadSource, error) {
	bad := domain.Fail("integrity_failure", "Solo payload proof is damaged")
	var core, principal, project, state, digest, sourcesDigest string
	var gotEpoch, count int64
	var barriers int
	var content []byte
	err := tx.QueryRowContext(ctx, `SELECT p.core_id,p.principal,p.project_scope,p.policy_epoch,p.payload_state,p.content_digest,z.source_count,z.sources_digest,(SELECT count(*) FROM erasure_objects o WHERE o.object_kind='solo_payload' AND o.object_id=p.payload_id) FROM solo_payloads p LEFT JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=?`, id).Scan(&core, &principal, &project, &gotEpoch, &state, &digest, &count, &sourcesDigest, &barriers)
	if err != nil || core != s.identity || principal != owner.principal || project != owner.selector.CurrentProject || gotEpoch != epoch {
		return "", nil, soloIntegritySafeWorkError(ctx, err, bad)
	}
	sources := []soloPayloadSource{}
	rows, err := tx.QueryContext(ctx, `SELECT target_ref_id,revision,role FROM solo_payload_sources WHERE payload_id=? ORDER BY target_ref_id,revision,role`, id)
	if err != nil {
		return "", nil, err
	}
	for rows.Next() {
		var source soloPayloadSource
		if err = rows.Scan(&source.TargetRefID, &source.Revision, &source.Role); err != nil {
			rows.Close()
			return "", nil, bad
		}
		sources = append(sources, source)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return "", nil, err
	}
	raw, _ := json.Marshal(sources)
	if int64(len(sources)) != count || count > 256 || soloDigest(raw) != sourcesDigest {
		return "", nil, bad
	}
	retained := make([]soloRetainedSource, 0, len(sources))
	for i, source := range sources {
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || (source.Role != "privacy" && source.Role != "support") || (i > 0 && compareSoloPayloadSource(sources[i-1], source) >= 0) {
			return "", nil, bad
		}
		var target domain.SoloTarget
		if err = tx.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, source.TargetRefID).Scan(&target.Kind, &target.ID, &target.ProjectScope, &target.StateKind, &target.EntityID); err != nil || target.Validate() != nil {
			return "", nil, soloIntegritySafeWorkError(ctx, err, bad)
		}
		retained = append(retained, soloRetainedSource{soloPayloadSource: source, Target: target})
	}
	if barriers > 0 {
		var proof int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_objects o JOIN erasure_receipts r ON r.receipt_id=o.receipt_id WHERE o.object_kind='solo_payload' AND o.object_id=? AND o.object_revision=1 AND o.binding_hash=? AND r.core_id=? AND r.policy_epoch>=? AND r.object_count=(SELECT count(*) FROM erasure_objects WHERE receipt_id=r.receipt_id)`, id, digest, s.identity, epoch).Scan(&proof)
		if err != nil || proof != barriers {
			return "", nil, soloIntegritySafeWorkError(ctx, err, bad)
		}
	}
	expires, err := s.soloPayloadReadAuthority(ctx, tx, owner, retained, barriers > 0)
	if err != nil {
		return "", nil, err
	}
	for _, limit := range publicationExpiry {
		if limit != nil && !expires.IsZero() && (limit.IsZero() || expires.Before(*limit)) {
			*limit = expires
		}
	}
	if err = soloIntegrityContextError(ctx); err != nil {
		return "", nil, err
	}
	if !expires.IsZero() && !time.Now().Before(expires) {
		return "", nil, context.DeadlineExceeded
	}
	if state == "present" && barriers == 0 {
		// The SQL barrier is repeated at the content boundary even though the
		// authority lock and transaction retain the validated metadata snapshot.
		if err = tx.QueryRowContext(ctx, `SELECT content FROM solo_payloads WHERE payload_id=? AND payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='solo_payload' AND object_id=?)`, id, id).Scan(&content); err != nil {
			return "", nil, soloIntegritySafeWorkError(ctx, err, bad)
		}
		var envelope struct {
			Version string              `json:"version"`
			Value   json.RawMessage     `json:"value"`
			Sources []soloPayloadSource `json:"sources"`
		}
		if soloDigest(content) != digest || json.Unmarshal(content, &envelope) != nil || envelope.Version != "solo-payload/v1" || !reflect.DeepEqual(sources, envelope.Sources) {
			return "", nil, bad
		}
		canonical, _ := json.Marshal(envelope)
		if string(canonical) != string(content) {
			return "", nil, bad
		}
	} else if state == "receipt_redacted" {
		var proof int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_payload_redactions d JOIN erasure_objects o ON o.receipt_id=d.receipt_id AND o.object_kind='solo_payload' AND o.object_id=d.payload_id AND o.object_revision=1 JOIN erasure_receipts r ON r.receipt_id=d.receipt_id WHERE d.payload_id=? AND d.original_digest=? AND o.binding_hash=? AND r.core_id=? AND r.policy_epoch>=? AND r.object_count=(SELECT count(*) FROM erasure_objects WHERE receipt_id=r.receipt_id)`, id, digest, digest, s.identity, epoch).Scan(&proof)
		if err != nil || proof != 1 {
			return "", nil, soloIntegritySafeWorkError(ctx, err, bad)
		}
	} else if state != "present" || barriers == 0 {
		return "", nil, bad
	}
	return digest, sources, nil
}
