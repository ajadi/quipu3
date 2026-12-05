package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var soloSupersessionCommitSeam func(context.Context, *sql.Tx) error

// These hooks observe the canonical command's prepared and persisted values.
// They never manufacture a second supersession or replace its graph/CAS checks.
type supersessionSoloHooks struct {
	projectOnly bool
	lease       time.Time
	replay      func(context.Context, *sql.Tx, domain.SupersessionReceipt) error
	prepare     func(context.Context, *sql.Tx) error
	prepared    func(context.Context, *sql.Tx, scopepolicy.Snapshot, supersessionPrepared) error
	mutated     func(context.Context, *sql.Tx) error
	finalize    func(context.Context, *sql.Tx, domain.SupersessionReceipt) error
}

func resolveSoloSupersession(snapshot scopepolicy.Snapshot, principal string, selector *scopepolicy.Selector, operation string, hooks *supersessionSoloHooks) (scopepolicy.Decision, error) {
	if hooks != nil && hooks.projectOnly {
		return snapshot.ResolveProjectOnly(principal, selector, operation, time.Now().UTC())
	}
	return snapshot.Resolve(principal, selector, operation, time.Now().UTC())
}

// supersedeSolo enrolls an authenticated original act under its command identity.
// Public supersession and its ordinary replay path remain independent.
func (s *Store) supersedeSolo(ctx context.Context, binding soloIntakeAdmission, request domain.SupersessionCommand, admission scopepolicy.Admission) (domain.SupersessionReceipt, error) {
	return s.supersedeSoloMode(ctx, nil, binding, request, admission)
}

func (s *Store) supersedeSoloUsing(ctx context.Context, transaction *leaseTransaction, binding soloIntakeAdmission, request domain.SupersessionCommand, admission scopepolicy.Admission) (domain.SupersessionReceipt, error) {
	if transaction == nil {
		return domain.SupersessionReceipt{}, domain.Invalid("Solo supersession requires caller transaction")
	}
	return s.supersedeSoloMode(ctx, transaction, binding, request, admission)
}

func (s *Store) supersedeSoloMode(ctx context.Context, transaction *leaseTransaction, binding soloIntakeAdmission, request domain.SupersessionCommand, admission scopepolicy.Admission) (domain.SupersessionReceipt, error) {
	var zero domain.SupersessionReceipt
	var err error
	request, err = domain.NormalizeSupersession(request)
	if err != nil {
		return zero, err
	}
	if admission == nil || !scopepolicy.Text(binding.principal) {
		return zero, domain.Invalid("Solo supersession requires trusted binding and admission")
	}
	accessPrincipal := binding.principal
	var original soloIntakeAdmission
	var access *authorizedAccess
	var work soloDirectWork
	var sources []soloPayloadSource
	var prepared supersessionPrepared
	before := make(map[string]soloAtomImage)
	refs := make(map[string]string)
	changed := false
	sourcesReady := false
	var tx *sql.Tx
	workCtx := ctx
	var lease time.Time
	sourceRequest := scopepolicy.Creation{Dependencies: []scopepolicy.Source{{ID: request.OldID, Revision: request.OldRevision}, {ID: request.NewID, Revision: request.NewRevision}}}
	hooks := &supersessionSoloHooks{projectOnly: binding.token != ""}
	fence := func() error {
		if access == nil || tx == nil {
			return domain.Fail("integrity_failure", "Solo supersession authority not prepared")
		}
		if err := workCtx.Err(); err != nil {
			return err
		}
		if !time.Now().UTC().Before(lease) {
			return domain.Fail("policy_rejected", "Solo supersession original lease expired")
		}
		if err := access.currentUsing(workCtx, tx); err != nil {
			return err
		}
		fresh := original
		if !changed {
			if err := s.prepareSoloSupersessionBinding(workCtx, tx, &fresh, request); err != nil {
				return err
			}
			if !fresh.expiresAt.IsZero() && fresh.expiresAt.Before(lease) {
				return domain.Fail("policy_rejected", "Solo supersession original authority lease shortened")
			}
			// A freshly resolved default lease can move forward with time. It
			// never renews the original transaction's fixed publication deadline.
			fresh.expiresAt = original.expiresAt
			if !reflect.DeepEqual(fresh, original) {
				return domain.Fail("policy_rejected", "Solo supersession original binding changed")
			}
		} else {
			fresh.epoch = access.decision.Epoch
			if original.kind == "client" {
				g, err := loadClientGrant(workCtx, tx, original.grant.ID)
				if err != nil {
					return err
				}
				now := time.Now().UTC()
				if !reflect.DeepEqual(g, original.grant) || g.Revoked.Valid || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
					return domain.Fail("policy_rejected", "Solo supersession original client changed or expired")
				}
				d, revision, err := s.clientScope(workCtx, tx, g.Owner, g.Project, "operations", now)
				if err != nil {
					return err
				}
				if revision != g.PolicyRevision || d.Epoch != fresh.epoch || !now.Before(d.ExpiresAt) {
					return domain.Fail("policy_rejected", "Solo supersession project authority changed")
				}
			}
			for _, op := range []string{"get", "write", "relation_write"} {
				allowed, err := stateAuthority(workCtx, tx, s, original.principal, original.selector.CurrentProject, op, time.Now().UTC())
				if err != nil {
					return err
				}
				if !allowed {
					return domain.Fail("policy_rejected", "Solo supersession project authority unavailable")
				}
			}
		}
		if !sourcesReady {
			return nil
		}
		checked := sourceRequest
		if changed {
			snapshot, _, err := s.authorizationSnapshot(workCtx, tx)
			if err != nil {
				return err
			}
			copyAccess := access.clone()
			copyAccess.snapshot = snapshot
			access = copyAccess
			checked.Dependencies = []scopepolicy.Source{{ID: request.OldID, Revision: request.OldRevision + 1}, {ID: request.NewID, Revision: request.NewRevision + 1}, {ID: prepared.edge.ID, Revision: 1, Role: "reference-only"}}
		}
		_, err := access.soloCreationSources(workCtx, tx, checked, fresh, nil)
		return err
	}
	guarded := scopepolicy.Admission(func(callCtx context.Context, raw json.RawMessage) error {
		workCtx = callCtx
		if err := fence(); err != nil {
			return err
		}
		if err := admitAuthorization(callCtx, admission, raw); err != nil {
			return err
		}
		return fence()
	})
	hooks.prepare = func(callCtx context.Context, transaction *sql.Tx) error {
		tx, workCtx = transaction, callCtx
		if err := s.prepareSoloSupersessionBinding(callCtx, tx, &binding, request); err != nil {
			return err
		}
		if binding.principal != accessPrincipal {
			return domain.Fail("policy_rejected", "Solo supersession trusted principal changed")
		}
		original = binding
		snapshot, _, err := s.authorizationSnapshot(callCtx, tx)
		if err != nil {
			return err
		}
		d, err := resolveSoloSupersession(snapshot, original.principal, &original.selector, "relation_write", hooks)
		if err != nil {
			return err
		}
		lease = d.ExpiresAt
		if !original.expiresAt.IsZero() && original.expiresAt.Before(lease) {
			lease = original.expiresAt
		}
		for _, op := range []string{"get", "write"} {
			read, err := resolveSoloSupersession(snapshot, original.principal, &original.selector, op, hooks)
			if err != nil {
				return err
			}
			if read.ExpiresAt.Before(lease) {
				lease = read.ExpiresAt
			}
		}
		if original.kind == "client" {
			expires := time.UnixMicro(original.grant.Expires).UTC()
			if expires.Before(lease) {
				lease = expires
			}
		}
		hooks.lease = lease
		d.ExpiresAt = lease
		access = &authorizedAccess{store: s, snapshot: snapshot, decision: d}
		return fence()
	}
	hooks.replay = func(callCtx context.Context, transaction *sql.Tx, receipt domain.SupersessionReceipt) error {
		workCtx, tx = callCtx, transaction
		if err := s.soloSupersessionReplayProof(callCtx, tx, original, request, receipt); err != nil {
			return err
		}
		return fence()
	}
	hooks.prepared = func(callCtx context.Context, transaction *sql.Tx, snapshot scopepolicy.Snapshot, result supersessionPrepared) error {
		workCtx, tx, prepared = callCtx, transaction, result
		if err := fence(); err != nil {
			return err
		}
		var err error
		sources, err = access.soloCreationSources(callCtx, tx, sourceRequest, original, guarded)
		if err != nil {
			return err
		}
		sourcesReady = true
		for _, id := range []string{request.OldID, request.NewID} {
			image, err := s.readSoloAtomImage(callCtx, tx, id)
			if err != nil {
				return err
			}
			expected := request.OldRevision
			if id == request.NewID {
				expected = request.NewRevision
			}
			if !image.Present || image.Atom.Revision != expected {
				return domain.Fail("conflict", "Solo supersession participant changed")
			}
			before[id] = image
			kind := "atom"
			if image.Atom.Kind == "relationship" {
				kind = "relation"
			}
			ref, err := soloApplyTarget(callCtx, tx, domain.SoloTarget{Kind: kind, ID: id}, guarded)
			if err != nil {
				return err
			}
			refs[id] = ref
			sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: expected + 1, Role: "privacy"})
		}
		ref, err := soloApplyTarget(callCtx, tx, domain.SoloTarget{Kind: "relation", ID: result.edge.ID}, guarded)
		if err != nil {
			return err
		}
		refs[result.edge.ID] = ref
		sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: 1, Role: "privacy"})
		slices.SortFunc(sources, compareSoloPayloadSource)
		sources = slices.Compact(sources)
		work, err = enrollSoloDirect(callCtx, s, tx, original, request.CommandID, request, sources, guarded)
		return err
	}
	hooks.mutated = func(callCtx context.Context, transaction *sql.Tx) error {
		workCtx, tx = callCtx, transaction
		post := access.clone()
		post.decision.Epoch = original.epoch + 3 + int64(len(request.Memberships))
		access, changed = post, true
		return fence()
	}
	hooks.finalize = func(callCtx context.Context, transaction *sql.Tx, receipt domain.SupersessionReceipt) error {
		workCtx, tx = callCtx, transaction
		if !changed || work.AdmissionID == "" || receipt.OldID != prepared.old.ID || receipt.NewID != prepared.new.ID || receipt.RelationID != prepared.edge.ID || receipt.OldRevision != prepared.old.Revision || receipt.NewRevision != prepared.new.Revision {
			return domain.Fail("integrity_failure", "Solo supersession canonical receipt differs")
		}
		m := soloApplyContext{AdmissionID: work.AdmissionID, SessionID: work.SessionID, Core: s.identity, Principal: original.principal, Project: original.selector.CurrentProject, WorkDigest: work.Digest, OriginKind: "direct", OriginID: request.CommandID, Consumer: "direct", Epoch: original.epoch, OriginRevision: 1, Admission: admission, Fence: fence}
		at := time.Now().UTC()
		for _, atom := range []domain.Atom{prepared.old, prepared.new, prepared.edge} {
			after, err := s.readSoloAtomImage(callCtx, tx, atom.ID)
			if err != nil {
				return err
			}
			if !after.Present || !reflect.DeepEqual(after.Atom, atom) || !reflect.DeepEqual(after.Object, prepared.post.Objects[atom.ID]) {
				return domain.Fail("integrity_failure", "Solo supersession actual result differs")
			}
			prior := before[atom.ID]
			kind := "field"
			if !prior.Present {
				kind = "edge"
			}
			fields, err := soloAtomFields(prior, after)
			if err != nil {
				return err
			}
			if err = recordSoloApplyEffect(callCtx, tx, m, kind, refs[atom.ID], atom.Revision, fields, prior, after, sources, at); err != nil {
				return err
			}
		}
		if soloSupersessionCommitSeam != nil {
			if err := soloSupersessionCommitSeam(callCtx, tx); err != nil {
				return err
			}
		}
		if err := completeSoloApply(callCtx, tx, m, receipt, sources, at); err != nil {
			return err
		}
		return fence()
	}
	if transaction != nil {
		return s.supersedeTransaction(ctx, transaction, binding.principal, &binding.selector, request, guarded, false, nil, hooks, false)
	}
	return s.supersedeWithSolo(ctx, binding.principal, &binding.selector, request, guarded, false, nil, hooks)
}

// soloSupersessionReplayProof validates the retained enrollment and completed
// effect manifest. It does not enroll again or refresh the issuing client grant.
func (s *Store) soloSupersessionReplayProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, request domain.SupersessionCommand, receipt domain.SupersessionReceipt) error {
	bad := domain.Fail("integrity_failure", "Solo supersession replay proof is damaged")
	var admission, session, origin, result, digest, sealed, work, receiptWork, scope string
	var epoch, at, completed, ordinal, roots int64
	var grant sql.NullString
	var revision sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT a.admission_id,a.session_id,a.origin_payload_id,a.policy_epoch,a.admitted_at,a.ordinal,a.grant_id,a.grant_revision,a.source_scope,a.consumers_digest,z.root_consumer_count,z.consumers_digest,c.work_digest,r.work_digest,r.result_payload_id,r.completed_at FROM solo_session_admissions a LEFT JOIN solo_session_admission_seals z USING(admission_id) LEFT JOIN solo_session_consumers c ON c.admission_id=a.admission_id AND c.consumer='direct' AND c.parent_consumer IS NULL LEFT JOIN solo_session_consumer_receipts r ON r.admission_id=c.admission_id AND r.consumer=c.consumer WHERE a.origin_kind='direct' AND a.origin_id=?`, request.CommandID).Scan(&admission, &session, &origin, &epoch, &at, &ordinal, &grant, &revision, &scope, &digest, &roots, &sealed, &work, &receiptWork, &result, &completed)
	if err != nil {
		return bad
	}
	if session != owner.id || scope != owner.selector.CurrentProject || owner.kind == "client" && (!grant.Valid || !revision.Valid || grant.String != owner.grant.ID || revision.Int64 != owner.grant.Revision) || owner.kind != "client" && (grant.Valid || revision.Valid) {
		return domain.Fail("conflict", "Solo supersession original binding differs")
	}
	if roots != 1 || digest != sealed || work != receiptWork || completed < at {
		return bad
	}
	// Retained seals establish integrity, not current disclosure authority.
	// Resolve every copied source from metadata before hydrating typed images;
	// historical source revisions may differ from their current readable heads.
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	var readDecision scopepolicy.Decision
	if owner.kind == "client" {
		readDecision, err = snapshot.ResolveProjectOnly(owner.principal, &owner.selector, "get", time.Now().UTC())
	} else {
		readDecision, err = snapshot.Resolve(owner.principal, &owner.selector, "get", time.Now().UTC())
	}
	if err != nil {
		return err
	}
	sourceRows, err := tx.QueryContext(ctx, `SELECT DISTINCT t.target_kind,t.target_id FROM solo_payload_sources p JOIN solo_targets t USING(target_ref_id) WHERE p.payload_id=?`, origin)
	if err != nil {
		return err
	}
	for sourceRows.Next() {
		var kind, id string
		if err = sourceRows.Scan(&kind, &id); err != nil {
			sourceRows.Close()
			return bad
		}
		if kind != "atom" && kind != "relation" {
			sourceRows.Close()
			return bad
		}
		if _, allowed := readDecision.Permissions[id]; !allowed {
			sourceRows.Close()
			return domain.Fail("policy_rejected", "Solo supersession retained source read authority unavailable")
		}
	}
	err = sourceRows.Err()
	sourceRows.Close()
	if err != nil {
		return err
	}
	originDigest, sources, err := s.soloSealPayload(ctx, tx, owner, origin, epoch)
	if err != nil {
		return err
	}
	encoded, _ := json.Marshal([]string{"solo-direct-work/v1", request.CommandID, originDigest, "direct"})
	rootBytes, _ := json.Marshal([]soloConsumerRoot{{Consumer: "direct", Digest: work}})
	if soloDigest(encoded) != work || soloDigest(rootBytes) != digest {
		return bad
	}
	var consumers int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_session_consumers WHERE admission_id=?`, admission).Scan(&consumers); err != nil || consumers != 1 {
		return bad
	}
	// The shared verifier authenticates root, payload, effect and source seals.
	// Its bounded session manifest also detects detached or invented effects.
	var cutoff int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=?`, owner.id).Scan(&cutoff); err != nil {
		return err
	}
	if _, _, _, _, err = s.soloSealCoverage(ctx, tx, owner, cutoff); err != nil {
		return err
	}
	read := func(id string, value any) error {
		if _, _, e := s.soloSealPayload(ctx, tx, owner, id, epoch); e != nil {
			return e
		}
		var raw []byte
		e := tx.QueryRowContext(ctx, `SELECT content FROM solo_payloads p WHERE payload_id=? AND payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects o WHERE o.object_kind='solo_payload' AND o.object_id=p.payload_id)`, id).Scan(&raw)
		if e != nil {
			return domain.Fail("not_found", "Solo supersession payload is unavailable")
		}
		var envelope struct {
			Value json.RawMessage `json:"value"`
		}
		if json.Unmarshal(raw, &envelope) != nil || json.Unmarshal(envelope.Value, value) != nil {
			return bad
		}
		return nil
	}
	var act struct {
		Kind     string                     `json:"kind"`
		OriginID string                     `json:"origin_id"`
		Act      domain.SupersessionCommand `json:"act"`
	}
	if err = read(origin, &act); err != nil {
		return err
	}
	if act.Kind != "direct" || act.OriginID != request.CommandID || !reflect.DeepEqual(act.Act, request) {
		return domain.Fail("conflict", "Solo supersession original act differs")
	}
	var saved domain.SupersessionReceipt
	if err = read(result, &saved); err != nil {
		return err
	}
	if saved != receipt {
		return bad
	}
	type effect struct {
		id, kind, before, after, fields string
		revision                        int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT t.target_id,e.effect_kind,e.target_revision,e.before_payload_id,e.after_payload_id,e.exact_fields_payload_id FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) WHERE e.admission_id=? AND e.consumer='direct' AND e.session_id=? AND e.origin_kind='direct' AND e.origin_id=? AND e.origin_revision=1 ORDER BY e.ordinal`, admission, session, request.CommandID)
	if err != nil {
		return err
	}
	var effects []effect
	for rows.Next() {
		var e effect
		if err = rows.Scan(&e.id, &e.kind, &e.revision, &e.before, &e.after, &e.fields); err != nil {
			rows.Close()
			return bad
		}
		effects = append(effects, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(effects) != 3 {
		return bad
	}
	seen := map[string]bool{}
	for _, e := range effects {
		if seen[e.id] {
			return bad
		}
		seen[e.id] = true
		var before, after soloAtomImage
		var fields []string
		if err = read(e.before, &before); err != nil {
			return err
		}
		if err = read(e.after, &after); err != nil {
			return err
		}
		if err = read(e.fields, &fields); err != nil {
			return err
		}
		want, err := soloAtomFields(before, after)
		if err != nil || !reflect.DeepEqual(want, fields) || !after.Present || after.Atom.ID != e.id || after.Atom.Revision != e.revision {
			return bad
		}
		switch e.id {
		case receipt.OldID, receipt.NewID:
			r := request.OldRevision
			if e.id == receipt.NewID {
				r = request.NewRevision
			}
			if e.kind != "field" || !before.Present || before.Atom.ID != e.id || before.Atom.Revision != r || e.revision != r+1 {
				return bad
			}
		case receipt.RelationID:
			if e.kind != "edge" || before.Present || e.revision != 1 || !reflect.DeepEqual(after.Object.Guard.Endpoints, []string{receipt.OldID, receipt.NewID}) {
				return bad
			}
		default:
			return bad
		}
		_, got, err := s.soloSealPayload(ctx, tx, owner, e.after, epoch)
		if err != nil || !reflect.DeepEqual(got, sources) {
			return bad
		}
	}
	return nil
}

// prepareSoloSupersessionBinding admits an original-command retry only across
// that command's exact canonical epoch delta. The retained proof is verified
// before any result disclosure; no grant is refreshed or re-enrolled.
func (s *Store) prepareSoloSupersessionBinding(ctx context.Context, tx *sql.Tx, m *soloIntakeAdmission, request domain.SupersessionCommand) error {
	if m.token == "" {
		return m.prepare(ctx, s, tx)
	}
	var epoch, revision int64
	var session, grantID, project string
	err := tx.QueryRowContext(ctx, `SELECT session_id,grant_id,grant_revision,source_scope,policy_epoch FROM solo_session_admissions WHERE origin_kind='direct' AND origin_id=?`, request.CommandID).Scan(&session, &grantID, &revision, &project, &epoch)
	if err == sql.ErrNoRows {
		return m.prepare(ctx, s, tx)
	}
	if err != nil {
		return err
	}
	id, secret, err := parseClientToken(m.token)
	if err != nil {
		return err
	}
	g, err := loadClientGrant(ctx, tx, id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	hash := sha256.Sum256(secret[:])
	stored, err := hex.DecodeString(g.Hash)
	if !g.matchesTokenKind(m.token) || err != nil || len(stored) != len(hash) || subtle.ConstantTimeCompare(hash[:], stored) != 1 || g.Revoked.Valid || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires || g.Project != m.selector.CurrentProject {
		return domain.Fail("policy_rejected", "original client credential unavailable")
	}
	if session != m.id || project != m.selector.CurrentProject || grantID != id || revision != g.Revision {
		return domain.Fail("conflict", "Solo original client binding differs")
	}
	var actions []string
	if json.Unmarshal([]byte(g.Actions), &actions) != nil || !slices.Contains(actions, "operations") {
		return domain.Fail("policy_rejected", "original operations action unavailable")
	}
	d, policyRevision, err := s.clientScope(ctx, tx, g.Owner, g.Project, "operations", now)
	if err != nil {
		return err
	}
	if d.Epoch == g.PolicyEpoch && g.PolicyEpoch == epoch {
		return m.prepare(ctx, s, tx)
	}
	if g.PolicyEpoch != epoch || policyRevision != g.PolicyRevision || d.Epoch != epoch+3+int64(len(request.Memberships)) || !now.Before(d.ExpiresAt) {
		return domain.Fail("policy_rejected", "original client epoch or policy changed")
	}
	m.kind, m.principal, m.binding, m.grant, m.epoch = "client", g.Owner, g.ClientID, g, d.Epoch
	m.expiresAt = d.ExpiresAt
	if expiry := time.UnixMicro(g.Expires).UTC(); expiry.Before(m.expiresAt) {
		m.expiresAt = expiry
	}
	var matches bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind='client' AND binding_id=? AND project_scope=?)`, m.id, s.identity, m.principal, m.binding, m.selector.CurrentProject).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return domain.Fail("policy_rejected", "Solo client registry unavailable")
	}
	return nil
}
