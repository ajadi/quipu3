package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloWithdrawPreviewReceipt is a bounded page of one immutable manifest. A
// complete receipt does not execute withdrawal or advertise a transport path.
type SoloWithdrawPreviewReceipt = domain.SoloWithdrawPreviewReceipt

type soloWithdrawalEffect = domain.SoloWithdrawalEffect

type soloWithdrawalWitness struct {
	Version        string                              `json:"version"`
	Selector       scopepolicy.Selector                `json:"selector"`
	Arguments      domain.SoloWithdrawPreviewArguments `json:"arguments"`
	Epoch          int64                               `json:"policy_epoch"`
	GrantID        string                              `json:"grant_id,omitempty"`
	GrantRevision  int64                               `json:"grant_revision,omitempty"`
	Count          int                                 `json:"manifest_count"`
	Digest         string                              `json:"manifest_digest"`
	FrontierDigest string                              `json:"dependency_frontier_digest"`
	SessionDigest  string                              `json:"session_digest,omitempty"`
	SessionCutoff  int64                               `json:"session_cutoff,omitempty"`
}

type soloWithdrawalPlan struct {
	Witness  soloWithdrawalWitness
	Effects  []soloWithdrawalEffect
	Deadline time.Time
}

func (s *Store) PreviewSoloWithdrawal(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloWithdrawPreviewArguments, admission scopepolicy.Admission) (SoloWithdrawPreviewReceipt, error) {
	return s.previewSoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, nil)
}
func (s *Store) PreviewSoloClientWithdrawal(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloWithdrawPreviewArguments, admission scopepolicy.Admission) (SoloWithdrawPreviewReceipt, error) {
	if token == "" {
		return SoloWithdrawPreviewReceipt{}, domain.Invalid("client credential required")
	}
	return s.previewSoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, nil)
}

// Callbacks run under the authority read fence and must not reenter Store.
func (s *Store) DeliverSoloWithdrawalPreview(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloWithdrawPreviewArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawPreviewReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.previewSoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, publish)
	return err
}
func (s *Store) DeliverSoloClientWithdrawalPreview(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloWithdrawPreviewArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawPreviewReceipt) error) error {
	if token == "" || publish == nil {
		return domain.Invalid("credential and publication callback required")
	}
	_, err := s.previewSoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, publish)
	return err
}

func normalizeSoloWithdrawal(args domain.SoloWithdrawPreviewArguments) (domain.SoloWithdrawPreviewArguments, error) {
	raw, err := json.Marshal(args)
	if err != nil || len(raw) > domain.SoloOperationsMaxBytes {
		return args, domain.Invalid("withdrawal selector exceeds bound")
	}
	if (args.SessionID == "") == (len(args.Targets) == 0) || len(args.Targets) > 32 {
		return args, domain.Invalid("withdrawal requires session or exact targets")
	}
	if args.SessionID != "" && domain.ValidateSoloID(args.SessionID) != nil {
		return args, domain.Invalid("invalid withdrawal session")
	}
	args.Targets = slices.Clone(args.Targets)
	for _, t := range args.Targets {
		if err = t.Validate(); err != nil {
			return args, err
		}
	}
	slices.SortFunc(args.Targets, func(a, b domain.SoloExactTarget) int {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return strings.Compare(string(x), string(y))
	})
	for i := 1; i < len(args.Targets); i++ {
		if args.Targets[i] == args.Targets[i-1] {
			return args, domain.Invalid("duplicate withdrawal target")
		}
	}
	if args.Cursor != "" {
		if _, _, err = soloWithdrawalCursor(args.Cursor); err != nil {
			return args, err
		}
	}
	return args, nil
}
func soloWithdrawalCursor(cursor string) (string, int, error) {
	p := strings.Split(cursor, ":")
	if len(p) != 2 || domain.ValidateSoloID(p[0]) != nil {
		return "", 0, domain.Invalid("invalid withdrawal cursor")
	}
	n, err := strconv.Atoi(p[1])
	if err != nil || n < 1 || strconv.Itoa(n) != p[1] {
		return "", 0, domain.Invalid("invalid withdrawal cursor")
	}
	return p[0], n, nil
}
func soloWithdrawalMinimum(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// All content authorization happens during planning, before even counts/digests
// are published. Aggregate witnesses contain hashes only; every inverse copy has
// its own closed source projection, avoiding a fictitious 256-source session cap.
func (s *Store) soloWithdrawalPlan(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, args domain.SoloWithdrawPreviewArguments) (soloWithdrawalPlan, error) {
	// This context remains inside this read-only proof phase. Every replan,
	// including publication in a new transaction, receives its own snapshot.
	ctx = withSoloAuthoritySnapshot(ctx, s, tx)
	var zero soloWithdrawalPlan
	owner, _, _, deadline, err := s.correctAuthority(ctx, tx, owner, nil, 0)
	if err != nil {
		return zero, err
	}
	result := soloWithdrawalPlan{Effects: []soloWithdrawalEffect{}, Deadline: deadline}
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, func(v time.Time) error { result.Deadline = soloWithdrawalMinimum(result.Deadline, v); return nil })
	selected := args
	selected.Cursor = ""
	result.Witness = soloWithdrawalWitness{Version: "solo-withdrawal-witness/v1", Selector: owner.selector, Arguments: selected, Epoch: owner.epoch}
	if owner.kind == "client" {
		result.Witness.GrantID = owner.grant.ID
		result.Witness.GrantRevision = owner.grant.Revision
	}
	type location struct {
		session string
		ordinal int64
	}
	locations := []location{}
	if args.SessionID != "" {
		owner.id = args.SessionID
		if err = owner.prepare(ctx, s, tx); err != nil {
			return zero, err
		}
		var phase, digest string
		var cutoff, count int64
		if err = tx.QueryRowContext(ctx, `SELECT phase,admission_cutoff,effect_count,effects_digest FROM solo_session_phases WHERE session_id=? ORDER BY revision DESC LIMIT 1`, owner.id).Scan(&phase, &cutoff, &count, &digest); err != nil || phase != "sealed" {
			return zero, soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
		}
		n, hash, _, pending, e := s.soloSealCoverage(ctx, tx, owner, cutoff, &result.Deadline)
		if e != nil {
			return zero, e
		}
		if pending != 0 || n != count || hash != digest {
			return zero, soloCompensationRecovery()
		}
		result.Witness.SessionDigest = digest
		result.Witness.SessionCutoff = cutoff
		rows, e := tx.QueryContext(ctx, `SELECT ordinal FROM solo_session_effects WHERE session_id=? ORDER BY ordinal`, owner.id)
		if e != nil {
			return zero, e
		}
		for rows.Next() {
			var n int64
			if e = rows.Scan(&n); e != nil {
				rows.Close()
				return zero, e
			}
			locations = append(locations, location{owner.id, n})
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return zero, e
		}
	} else {
		for _, target := range args.Targets {
			rows, e := tx.QueryContext(ctx, `SELECT e.session_id,e.ordinal FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) JOIN solo_sessions s ON s.session_id=e.session_id WHERE t.target_kind=? AND coalesce(t.target_id,'')=? AND coalesce(t.project_scope,'')=? AND coalesce(t.state_kind,'')=? AND coalesce(t.entity_id,'')=? AND e.target_revision=? AND s.core_id=? AND s.principal=? AND s.binding_kind=? AND s.binding_id=? AND s.project_scope=? ORDER BY e.session_id,e.ordinal`, target.Kind, target.ID, target.ProjectScope, target.StateKind, target.EntityID, target.Revision, s.identity, owner.principal, owner.kind, owner.binding, owner.selector.CurrentProject)
			if e != nil {
				return zero, e
			}
			matches := []location{}
			for rows.Next() {
				var l location
				if e = rows.Scan(&l.session, &l.ordinal); e != nil {
					rows.Close()
					return zero, e
				}
				matches = append(matches, l)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return zero, e
			}
			if len(matches) != 1 {
				return zero, soloCompensationRecovery()
			}
			locations = append(locations, matches[0])
		}
		slices.SortFunc(locations, func(a, b location) int {
			if n := strings.Compare(a.session, b.session); n != 0 {
				return n
			}
			if a.ordinal < b.ordinal {
				return -1
			}
			if a.ordinal > b.ordinal {
				return 1
			}
			return 0
		})
	}
	manifestBytes := 2 // canonical JSON array brackets; each entry is encoded once.
	for _, l := range locations {
		o := owner
		o.id = l.session
		if err = o.prepare(ctx, s, tx); err != nil {
			return zero, err
		}
		effect := soloWithdrawalEffect{SessionID: l.session, SessionOrdinal: l.ordinal, Sources: []soloPayloadSource{}}
		err = tx.QueryRowContext(ctx, `SELECT e.target_ref_id,t.target_kind,coalesce(t.target_id,''),coalesce(t.project_scope,''),coalesce(t.state_kind,''),coalesce(t.entity_id,''),e.target_revision,e.effect_kind,e.origin_kind,e.origin_id,e.origin_revision FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) WHERE session_id=? AND ordinal=?`, l.session, l.ordinal).Scan(&effect.TargetRefID, &effect.Target.Kind, &effect.Target.ID, &effect.Target.ProjectScope, &effect.Target.StateKind, &effect.Target.EntityID, &effect.TargetRevision, &effect.Kind, &effect.OriginKind, &effect.OriginID, &effect.OriginRevision)
		if err != nil {
			return zero, soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
		}
		rows, e := tx.QueryContext(ctx, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role`, l.session, l.ordinal)
		if e != nil {
			return zero, e
		}
		for rows.Next() {
			var src soloPayloadSource
			if e = rows.Scan(&src.TargetRefID, &src.Revision, &src.Role); e != nil {
				rows.Close()
				return zero, e
			}
			effect.Sources = append(effect.Sources, src)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return zero, e
		}
		if err = s.soloWithdrawalSources(ctx, tx, o, effect.Sources, &result.Deadline, effect.Kind == "edge"); err != nil {
			return zero, err
		}
		if effect.Kind == "field" {
			p, e := s.planSoloAtomCompensation(ctx, tx, o, l.ordinal)
			if e != nil {
				return zero, e
			}
			effect.ExpectedHead = p.ExpectedRevision
			// Every retained revision used by the inverse is an exact privacy source,
			// including the current head and the canonical attempted-field history.
			for _, event := range p.HistoryEvents {
				var revision int64
				if err = tx.QueryRowContext(ctx, `SELECT atom_revision FROM events WHERE id=? AND atom_id=?`, event, p.TargetID).Scan(&revision); err != nil {
					return zero, soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
				}
				effect.Sources = append(effect.Sources, soloPayloadSource{TargetRefID: effect.TargetRefID, Revision: revision, Role: "privacy"})
			}
			slices.SortFunc(effect.Sources, compareSoloPayloadSource)
			effect.Sources = slices.Compact(effect.Sources)
			if err = s.soloWithdrawalSources(ctx, tx, o, effect.Sources, &result.Deadline, false); err != nil {
				return zero, err
			}
			effect.Disposition = "apply"
			before := map[string]any{}
			after := map[string]any{}
			for _, f := range p.Fields {
				switch f {
				case "atom.confidence":
					before[f] = p.Restored.Confidence
					after[f] = p.Current.Confidence
				case "atom.importance":
					before[f] = p.Restored.Importance
					after[f] = p.Current.Importance
				case "atom.valid_from":
					before[f] = p.Restored.ValidFrom
					after[f] = p.Current.ValidFrom
				case "atom.valid_until":
					before[f] = p.Restored.ValidUntil
					after[f] = p.Current.ValidUntil
				case "atom.value":
					before[f] = p.Restored.Value
					after[f] = p.Current.Value
				case "atom.status":
					before[f] = p.Restored.Status
					after[f] = p.Current.Status
				default:
					return zero, domain.Fail("unsupported_effect", "unknown field inverse")
				}
			}
			effect.Inverse, err = json.Marshal(map[string]any{"version": "solo-field-inverse/v1", "fields": p.Fields, "before": before, "after": after})
			if err != nil {
				return zero, err
			}
			head, _ := json.Marshal(p.Current)
			effect.Frontier, err = json.Marshal(map[string]any{"history_events": p.HistoryEvents, "head_digest": soloDigest(head)})
		} else {
			p, e := s.soloTypedCompensation(ctx, tx, o, l.ordinal)
			if e != nil {
				return zero, e
			}
			effect.ExpectedHead = p.ExpectedHead
			effect.Disposition = p.Disposition
			effect.Inverse, err = json.Marshal(p.Inverse)
			if err != nil {
				return zero, err
			}
			effect.Frontier, err = json.Marshal(p.Frontier)
			effect.Sources = append(effect.Sources, p.Sources...)
			slices.SortFunc(effect.Sources, compareSoloPayloadSource)
			effect.Sources = slices.Compact(effect.Sources)
			if e = s.soloWithdrawalSources(ctx, tx, o, effect.Sources, &result.Deadline, effect.Kind == "edge"); e != nil {
				return zero, e
			}
		}
		if err != nil {
			return zero, err
		}
		if effect.ExpectedHead < 1 || effect.Disposition != "apply" && effect.Disposition != "preserve" {
			return zero, soloCompensationRecovery()
		}
		result.Effects = append(result.Effects, effect)
		// Bound the entire retained manifest, never truncate at a lifetime effect count.
		raw, e := json.Marshal(effect)
		if e != nil {
			return zero, e
		}
		manifestBytes += len(raw)
		if len(result.Effects) > 1 {
			manifestBytes++
		}
		if manifestBytes > 262144 {
			return zero, domain.Fail("quota_exceeded", "withdrawal manifest exceeds aggregate byte bound")
		}
	}
	raw, err := json.Marshal(result.Effects)
	if err != nil {
		return zero, err
	}
	frontier := make([]json.RawMessage, len(result.Effects))
	for i, e := range result.Effects {
		frontier[i] = e.Frontier
	}
	f, err := json.Marshal(frontier)
	if err != nil {
		return zero, err
	}
	result.Witness.Count = len(result.Effects)
	result.Witness.Digest = soloDigest(raw)
	result.Witness.FrontierDigest = soloDigest(f)
	return result, nil
}

func (s *Store) soloWithdrawalSources(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, sources []soloPayloadSource, deadline *time.Time, edge bool) error {
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	retained := []soloRetainedSource{}
	for _, src := range sources {
		r := soloRetainedSource{soloPayloadSource: src}
		if err = tx.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, src.TargetRefID).Scan(&r.Target.Kind, &r.Target.ID, &r.Target.ProjectScope, &r.Target.StateKind, &r.Target.EntityID); err != nil {
			return soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
		}
		if err = p.soloSourceAuthority(ctx, tx, r); err != nil {
			return err
		}
		retained = append(retained, r)
	}
	expiry, err := s.soloPayloadReadAuthority(ctx, tx, owner, retained, false)
	if err != nil {
		return err
	}
	*deadline = soloWithdrawalMinimum(*deadline, expiry)
	if err = p.validateAuthority(ctx); err != nil {
		return err
	}
	resolve := p.snapshot.Resolve
	if owner.kind == "client" {
		resolve = p.snapshot.ResolveProjectOnly
	}
	ops := []string{"write"}
	if edge {
		ops = append(ops, "relation_write")
	}
	for _, op := range ops {
		d, e := resolve(owner.principal, &owner.selector, op, time.Now().UTC())
		if e != nil {
			return e
		}
		for id := range p.authority {
			if !episodePermitted(p.snapshot, d, p.snapshot.Objects[id]) {
				return domain.Fail("policy_rejected", "withdrawal source write authority unavailable")
			}
		}
		*deadline = soloWithdrawalMinimum(*deadline, d.ExpiresAt)
	}
	return soloIntegrityContextError(ctx)
}

func (s *Store) previewSoloWithdrawal(ctx context.Context, principal, binding, token string, selector scopepolicy.Selector, commandID string, args domain.SoloWithdrawPreviewArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawPreviewReceipt) error) (out SoloWithdrawPreviewReceipt, resultErr error) {
	var zero SoloWithdrawPreviewReceipt
	var err error
	args, err = normalizeSoloWithdrawal(args)
	if err != nil {
		return zero, err
	}
	if admission == nil || domain.ValidateSoloID(commandID) != nil || token == "" && (!scopepolicy.Text(principal) || !scopepolicy.Text(binding) || len(binding) > 128) {
		return zero, domain.Invalid("withdrawal preview requires trusted identity and admission")
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	// The cause lets the session coverage check name an exhausted budget instead
	// of reporting a session it could not finish checking as damaged.
	ctx, cancel := context.WithTimeoutCause(ctx, domain.SoloRequestBudget, domain.ErrSoloRequestBudget)
	defer cancel()
	requestContext := ctx
	defer func() {
		// Shared integrity readers intentionally hide unavailable retained proofs;
		// a request cancellation is still a cancellation, not corrupt storage.
		if resultErr != nil && requestContext.Err() != nil {
			out, resultErr = SoloWithdrawPreviewReceipt{}, requestContext.Err()
		}
	}()
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	tx := transaction.tx
	owner := soloIntakeAdmission{principal: principal, binding: binding, token: token, selector: selector}
	owner, _, _, _, err = s.correctAuthority(ctx, tx, owner, nil, 0)
	if err != nil {
		return zero, err
	}
	original := owner
	plan, err := s.soloWithdrawalPlan(ctx, tx, owner, args)
	if err != nil {
		return zero, err
	}
	witnessRaw, _ := json.Marshal(plan.Witness)
	original.expiresAt = soloWithdrawalMinimum(original.expiresAt, plan.Deadline)
	parentContext := ctx
	ctx, err = transaction.arm(original.expiresAt)
	if err != nil {
		return zero, err
	}
	fence := func() error {
		fresh, _, _, _, e := s.correctAuthority(ctx, tx, original, &original, original.epoch)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(fresh.grant, original.grant) {
			return domain.Fail("conflict", "withdrawal grant changed")
		}
		if !time.Now().Before(original.expiresAt) {
			return context.DeadlineExceeded
		}
		return soloIntegrityContextError(ctx)
	}
	// The SQL transaction supplies one immutable read snapshot and the Store read
	// lock fences in-process policy changes. Every candidate gets the cheap grant/
	// epoch fence; the full canonical closure is proved once before commit, rather
	// than quadratically rehydrating all inverses around each admission callback.
	fullFence := func() error {
		if e := fence(); e != nil {
			return e
		}
		fresh := original
		p, e := s.soloWithdrawalPlan(ctx, tx, fresh, args)
		if e != nil {
			return e
		}
		raw, _ := json.Marshal(p.Witness)
		if string(raw) != string(witnessRaw) {
			return domain.Fail("conflict", "withdrawal snapshot changed")
		}
		original.expiresAt = soloWithdrawalMinimum(original.expiresAt, p.Deadline)
		if !time.Now().Before(original.expiresAt) {
			return context.DeadlineExceeded
		}
		return soloIntegrityContextError(ctx)
	}
	admit := func(value any) error {
		if e := fence(); e != nil {
			return e
		}
		if e := admitAuthorization(ctx, admission, value); e != nil {
			return e
		}
		return fence()
	}
	now := time.Now().UTC().UnixMicro()
	request, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, map[string]any{"version": domain.SoloOperationsVersion, "operation": "withdraw.preview", "selector": selector, "arguments": args, "command_id": commandID})
	if err != nil {
		return zero, err
	}
	var op, digest, core, p, k, b, project string
	err = tx.QueryRowContext(ctx, `SELECT operation,request_digest,core_id,principal,binding_kind,binding_id,project_scope FROM solo_commands WHERE command_id=?`, commandID).Scan(&op, &digest, &core, &p, &k, &b, &project)
	existing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if existing && (op != "withdraw.preview" || digest != request.Digest || core != s.identity || p != owner.principal || k != owner.kind || b != owner.binding || project != selector.CurrentProject) {
		return zero, domain.Fail("conflict", "command identity is already bound")
	}
	previewID, start := "", 0
	if args.Cursor != "" {
		previewID, start, err = soloWithdrawalCursor(args.Cursor)
		if err != nil {
			return zero, err
		}
	}
	if existing {
		if err = s.soloSealCommandProof(ctx, tx, owner, commandID, request.Digest); err != nil {
			return zero, err
		}
		var resultID string
		if err = tx.QueryRowContext(ctx, `SELECT result_payload_id FROM solo_command_steps WHERE command_id=? AND step=1 AND state='complete'`, commandID).Scan(&resultID); err != nil {
			return zero, soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
		}
		var receipt SoloWithdrawPreviewReceipt
		if err = s.soloWithdrawalDecode(ctx, tx, owner, resultID, &receipt); err != nil {
			return zero, err
		}
		if receipt.CommandID != commandID || domain.ValidateSoloID(receipt.PreviewID) != nil {
			return zero, soloCompensationRecovery()
		}
		previewID = receipt.PreviewID
		retainedExpiry := receipt.ExpiresAt
		if err = s.soloWithdrawalWitnessProof(ctx, tx, owner, previewID, plan.Witness, &receipt.ExpiresAt); err != nil {
			return zero, err
		}
		if receipt.ExpiresAt != retainedExpiry {
			return zero, soloCompensationRecovery()
		}
		if err = s.soloWithdrawalProjection(ctx, tx, owner, previewID, plan, receipt.Complete); err != nil {
			return zero, err
		}
		if receipt.ManifestCount != len(plan.Effects) || receipt.ManifestDigest != plan.Witness.Digest {
			return zero, soloCompensationRecovery()
		}
		// Receipts are also verified against the reauthorized complete manifest.
		end := start + len(receipt.Manifest)
		if end > len(plan.Effects) {
			return zero, soloCompensationRecovery()
		}
		a, _ := json.Marshal(receipt.Manifest)
		b, _ := json.Marshal(plan.Effects[start:end])
		if string(a) != string(b) {
			return zero, soloCompensationRecovery()
		}
		wantCursor := ""
		if end < len(plan.Effects) {
			wantCursor = fmt.Sprintf("%s:%d", previewID, end)
		}
		if receipt.Complete != (end == len(plan.Effects)) || receipt.Cursor != wantCursor {
			return zero, soloCompensationRecovery()
		}
		var bound string
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(c.preview_id,p.preview_id) FROM solo_commands c LEFT JOIN solo_previews p ON p.command_id=c.command_id WHERE c.command_id=?`, commandID).Scan(&bound); err != nil || bound != previewID {
			return zero, soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
		}
		if err = fullFence(); err != nil {
			return zero, err
		}
		return s.soloWithdrawalFinish(parentContext, transaction, original, args, plan, receipt, publish)
	}
	expires := soloWithdrawalMinimum(time.UnixMicro(now).Add(5*time.Minute), original.expiresAt).UnixMicro()
	if args.Cursor != "" {
		if err = s.soloWithdrawalWitnessProof(ctx, tx, owner, previewID, plan.Witness, &expires); err != nil {
			return zero, err
		}
		if err = s.soloWithdrawalProjection(ctx, tx, owner, previewID, plan, false); err != nil {
			return zero, err
		}
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_preview_effects WHERE preview_id=?`, previewID).Scan(&count); err != nil {
			return zero, err
		}
		if start != count || start >= len(plan.Effects) {
			return zero, domain.Fail("conflict", "withdrawal cursor is stale")
		}
		var sealed bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_preview_seals WHERE preview_id=?)`, previewID).Scan(&sealed); err != nil {
			return zero, err
		}
		if sealed {
			return zero, domain.Fail("conflict", "withdrawal manifest is already sealed")
		}
	} else {
		previewID, err = newIntakeID()
		if err != nil {
			return zero, err
		}
	}
	receipt := SoloWithdrawPreviewReceipt{CommandID: commandID, PreviewID: previewID, Manifest: []soloWithdrawalEffect{}, ManifestCount: len(plan.Effects), ManifestDigest: plan.Witness.Digest, ExpiresAt: expires}
	end := start
	pageSources := []soloPayloadSource{}
	// A page is bounded both by the protocol effect ceiling and response bytes.
	for end < len(plan.Effects) && end-start < 256 {
		next := receipt
		next.Manifest = append(slices.Clone(receipt.Manifest), plan.Effects[end])
		next.Complete = end+1 == len(plan.Effects)
		if !next.Complete {
			next.Cursor = fmt.Sprintf("%s:%d", previewID, end+1)
		}
		raw, _ := json.Marshal(next)
		candidateSources := append(slices.Clone(pageSources), plan.Effects[end].Sources...)
		slices.SortFunc(candidateSources, compareSoloPayloadSource)
		candidateSources = slices.Compact(candidateSources)
		_, payloadErr := newSoloSourcedPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, next, candidateSources)
		if len(raw) > domain.SoloOperationsMaxBytes || len(candidateSources) > 256 || payloadErr != nil {
			break
		}
		receipt.Manifest = next.Manifest
		pageSources = candidateSources
		end++
	}
	if end == start && end < len(plan.Effects) {
		return zero, domain.Fail("quota_exceeded", "withdrawal effect exceeds response bound")
	}
	receipt.Complete = end == len(plan.Effects)
	if !receipt.Complete {
		receipt.Cursor = fmt.Sprintf("%s:%d", previewID, end)
	}
	// A page command is complete once that page is durably admitted; the immutable
	// preview remains unusable for apply until its independently proved seal.
	var grantID, grantRevision any
	if owner.kind == "client" {
		grantID, grantRevision = owner.grant.ID, owner.grant.Revision
	}
	var linked any
	if args.Cursor != "" {
		linked = previewID
	}
	command := map[string]any{"command_id": commandID, "operation": "withdraw.preview", "core_id": s.identity, "principal": owner.principal, "binding_kind": owner.kind, "binding_id": owner.binding, "project_scope": selector.CurrentProject, "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": linked, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": owner.epoch, "admitted_at": now}
	for _, v := range []any{request, command} {
		if err = admit(v); err != nil {
			return zero, err
		}
	}
	if err = insertSoloPayload(ctx, tx, request); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,preview_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,'withdraw.preview',?,?,?,?,?,?,?)`, commandID, s.identity, owner.principal, owner.kind, owner.binding, selector.CurrentProject, request.Digest, request.ID, linked, grantID, grantRevision, owner.epoch, now); err != nil {
		return zero, err
	}
	if args.Cursor == "" {
		normalized := args
		normalized.Cursor = ""
		selectorPayload, e := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, normalized)
		if e != nil {
			return zero, e
		}
		witness, e := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, plan.Witness)
		if e != nil {
			return zero, e
		}
		metadata := map[string]any{"preview_id": previewID, "command_id": commandID, "kind": "withdrawal", "selector_payload_id": selectorPayload.ID, "witness_payload_id": witness.ID, "witness_digest": witness.Digest, "issued_at": now, "expires_at": expires}
		for _, v := range []any{selectorPayload, witness, metadata} {
			if err = admit(v); err != nil {
				return zero, err
			}
		}
		for _, v := range []soloPayload{selectorPayload, witness} {
			if err = insertSoloPayload(ctx, tx, v); err != nil {
				return zero, err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_previews VALUES(?,?,'withdrawal',?,?,?,?,?)`, previewID, commandID, selectorPayload.ID, witness.ID, witness.Digest, now, expires); err != nil {
			return zero, err
		}
	}
	for i := start; i < end; i++ {
		e := plan.Effects[i]
		payload, x := newSoloSourcedPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, e, e.Sources)
		if x != nil {
			return zero, x
		}
		metadata := map[string]any{"preview_id": previewID, "ordinal": i + 1, "session_id": e.SessionID, "session_effect_ordinal": e.SessionOrdinal, "target_ref_id": e.TargetRefID, "target_revision": e.TargetRevision, "expected_head": e.ExpectedHead, "inverse_kind": e.Kind, "disposition": e.Disposition, "payload_id": payload.ID, "payload_digest": payload.Digest}
		for _, v := range []any{payload, metadata} {
			if err = admit(v); err != nil {
				return zero, err
			}
		}
		if err = insertSoloPayload(ctx, tx, payload); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_preview_effects VALUES(?,?,?,?,?,?,?,?,?,?,?)`, previewID, i+1, e.SessionID, e.SessionOrdinal, e.TargetRefID, e.TargetRevision, e.ExpectedHead, e.Kind, e.Disposition, payload.ID, payload.Digest); err != nil {
			return zero, err
		}
	}
	if receipt.Complete {
		coverage, e := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, plan.Witness)
		if e != nil {
			return zero, e
		}
		metadata := map[string]any{"preview_id": previewID, "manifest_count": len(plan.Effects), "manifest_digest": plan.Witness.Digest, "dependency_frontier_digest": plan.Witness.FrontierDigest, "coverage_payload_id": coverage.ID}
		for _, v := range []any{coverage, metadata} {
			if err = admit(v); err != nil {
				return zero, err
			}
		}
		if err = insertSoloPayload(ctx, tx, coverage); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_preview_seals VALUES(?,?,?,?,?)`, previewID, len(plan.Effects), plan.Witness.Digest, plan.Witness.FrontierDigest, coverage.ID); err != nil {
			return zero, err
		}
	}
	// Receipt carries inverse contents: close it over all sources on this bounded
	// page. A page cannot exceed the payload source ceiling independently of bytes.
	sources := []soloPayloadSource{}
	for _, e := range receipt.Manifest {
		sources = append(sources, e.Sources...)
	}
	slices.SortFunc(sources, compareSoloPayloadSource)
	sources = slices.Compact(sources)
	result, err := newSoloSourcedPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, receipt, sources)
	if err != nil {
		return zero, err
	}
	post, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, map[string]any{"preview_id": previewID, "manifest_digest": plan.Witness.Digest, "admitted_count": end, "complete": receipt.Complete})
	if err != nil {
		return zero, err
	}
	step := map[string]any{"command_id": commandID, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": owner.epoch, "postcondition_payload_id": post.ID, "result_payload_id": result.ID, "occurred_at": now}
	raw, _ := json.Marshal(step)
	stepDigest := soloDigest(raw)
	step["step_digest"] = stepDigest
	for _, v := range []any{result, post, step, map[string]any{"command_id": commandID, "initial_step": 1}} {
		if err = admit(v); err != nil {
			return zero, err
		}
	}
	for _, v := range []soloPayload{result, post} {
		if err = insertSoloPayload(ctx, tx, v); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps VALUES(?,1,NULL,?,'complete',1,?,?,?,?)`, commandID, stepDigest, owner.epoch, post.ID, result.ID, now); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, commandID); err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalProjection(ctx, tx, owner, previewID, plan, receipt.Complete); err != nil {
		return zero, err
	}
	if err = fullFence(); err != nil {
		return zero, err
	}
	return s.soloWithdrawalFinish(parentContext, transaction, original, args, plan, receipt, publish)
}

func (s *Store) soloWithdrawalDecode(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, value any) error {
	if _, _, err := s.soloSealPayload(ctx, tx, owner, id, owner.epoch, &owner.expiresAt); err != nil {
		return err
	}
	var content string
	err := tx.QueryRowContext(ctx, `SELECT content FROM solo_payloads p WHERE payload_id=? AND payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects e WHERE e.object_kind='solo_payload' AND e.object_id=p.payload_id)`, id).Scan(&content)
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if soloCompensationDecode([]byte(content), &envelope) != nil || envelope.Version != "solo-payload/v1" || soloCompensationDecode(envelope.Value, value) != nil {
		return soloCompensationRecovery()
	}
	return nil
}

func (s *Store) soloWithdrawalWitnessProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, witness soloWithdrawalWitness, expires *int64) error {
	var selectorID, witnessID, digest, core, principal, kind, binding, project string
	var epoch int64
	var gid sql.NullString
	var grev sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT p.selector_payload_id,p.witness_payload_id,p.witness_digest,p.expires_at,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.policy_epoch,c.grant_id,c.grant_revision FROM solo_previews p JOIN solo_commands c USING(command_id) WHERE p.preview_id=? AND p.kind='withdrawal'`, id).Scan(&selectorID, &witnessID, &digest, expires, &core, &principal, &kind, &binding, &project, &epoch, &gid, &grev)
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_found", "withdrawal preview unavailable"))
	}
	if core != s.identity || principal != owner.principal || kind != owner.kind || binding != owner.binding || project != owner.selector.CurrentProject {
		return domain.Fail("not_found", "withdrawal preview unavailable")
	}
	if epoch != owner.epoch || gid.String != witness.GrantID || grev.Int64 != witness.GrantRevision || time.Now().UnixMicro() >= *expires {
		return domain.Fail("conflict", "withdrawal preview authority or expiry changed")
	}
	var retained soloWithdrawalWitness
	if err = s.soloWithdrawalDecode(ctx, tx, owner, witnessID, &retained); err != nil {
		return err
	}
	raw, _ := json.Marshal(witness)
	other, _ := json.Marshal(retained)
	if string(raw) != string(other) {
		return domain.Fail("conflict", "withdrawal snapshot changed")
	}
	var selector domain.SoloWithdrawPreviewArguments
	if err = s.soloWithdrawalDecode(ctx, tx, owner, selectorID, &selector); err != nil {
		return err
	}
	a, _ := json.Marshal(selector)
	b, _ := json.Marshal(witness.Arguments)
	if string(a) != string(b) {
		return soloCompensationRecovery()
	}
	var actual string
	if err = tx.QueryRowContext(ctx, `SELECT content_digest FROM solo_payloads WHERE payload_id=?`, witnessID).Scan(&actual); err != nil || actual != digest {
		return soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
	}
	return nil
}

// Independently prove every persisted partition against the complete replanned
// manifest and its sourced payload, not just SQL's count or foreign-key checks.
func (s *Store) soloWithdrawalProjection(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, plan soloWithdrawalPlan, complete bool) error {
	type row struct {
		ordinal         int
		effect          soloWithdrawalEffect
		payload, digest string
	}
	rows, err := tx.QueryContext(ctx, `SELECT ordinal,session_id,session_effect_ordinal,target_ref_id,target_revision,expected_head,inverse_kind,disposition,payload_id,payload_digest FROM solo_preview_effects WHERE preview_id=? ORDER BY ordinal`, id)
	if err != nil {
		return err
	}
	entries := []row{}
	for rows.Next() {
		var r row
		if err = rows.Scan(&r.ordinal, &r.effect.SessionID, &r.effect.SessionOrdinal, &r.effect.TargetRefID, &r.effect.TargetRevision, &r.effect.ExpectedHead, &r.effect.Kind, &r.effect.Disposition, &r.payload, &r.digest); err != nil {
			rows.Close()
			return err
		}
		entries = append(entries, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(entries) > len(plan.Effects) || complete && len(entries) != len(plan.Effects) {
		return soloCompensationRecovery()
	}
	for i, r := range entries {
		want := plan.Effects[i]
		if r.ordinal != i+1 || r.effect.SessionID != want.SessionID || r.effect.SessionOrdinal != want.SessionOrdinal || r.effect.TargetRefID != want.TargetRefID || r.effect.TargetRevision != want.TargetRevision || r.effect.ExpectedHead != want.ExpectedHead || r.effect.Kind != want.Kind || r.effect.Disposition != want.Disposition {
			return soloCompensationRecovery()
		}
		var e soloWithdrawalEffect
		if err = s.soloWithdrawalDecode(ctx, tx, owner, r.payload, &e); err != nil {
			return err
		}
		a, _ := json.Marshal(e)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			return soloCompensationRecovery()
		}
		p, sources, e2 := soloPayloadMetadata(ctx, tx, r.payload)
		if e2 != nil || p.Digest != r.digest || len(sources) != len(want.Sources) {
			return soloCompensationRecovery()
		}
		for j, src := range sources {
			if src.soloPayloadSource != want.Sources[j] {
				return soloCompensationRecovery()
			}
		}
	}
	var count int
	var digest, frontier, coverage string
	err = tx.QueryRowContext(ctx, `SELECT manifest_count,manifest_digest,dependency_frontier_digest,coverage_payload_id FROM solo_preview_seals WHERE preview_id=?`, id).Scan(&count, &digest, &frontier, &coverage)
	if errors.Is(err, sql.ErrNoRows) && !complete {
		return nil
	}
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
	}
	if len(entries) != len(plan.Effects) || count != len(plan.Effects) || digest != plan.Witness.Digest || frontier != plan.Witness.FrontierDigest {
		return soloCompensationRecovery()
	}
	var witness soloWithdrawalWitness
	if err = s.soloWithdrawalDecode(ctx, tx, owner, coverage, &witness); err != nil {
		return err
	}
	a, _ := json.Marshal(witness)
	b, _ := json.Marshal(plan.Witness)
	if string(a) != string(b) {
		return soloCompensationRecovery()
	}
	return nil
}

func (s *Store) soloWithdrawalFinish(ctx context.Context, transaction *leaseTransaction, owner soloIntakeAdmission, args domain.SoloWithdrawPreviewArguments, plan soloWithdrawalPlan, result SoloWithdrawPreviewReceipt, publish func(context.Context, SoloWithdrawPreviewReceipt) error) (SoloWithdrawPreviewReceipt, error) {
	var zero SoloWithdrawPreviewReceipt
	if err := transaction.commit(); err != nil {
		return zero, err
	}
	if err := transaction.close(); err != nil {
		return zero, err
	}
	read, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer read.Rollback()
	fresh, _, _, _, err := s.correctAuthority(ctx, read, owner, &owner, owner.epoch)
	if err != nil {
		return zero, err
	}
	current, err := s.soloWithdrawalPlan(ctx, read, fresh, args)
	if err != nil {
		return zero, err
	}
	a, _ := json.Marshal(current.Witness)
	b, _ := json.Marshal(plan.Witness)
	if string(a) != string(b) {
		return zero, domain.Fail("conflict", "withdrawal changed before publication")
	}
	expiry := result.ExpiresAt
	if err = s.soloWithdrawalWitnessProof(ctx, read, fresh, result.PreviewID, current.Witness, &expiry); err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalProjection(ctx, read, fresh, result.PreviewID, current, result.Complete); err != nil {
		return zero, err
	}
	// Publication-only member; the retained receipt above stays unchanged.
	if err = soloPreviewArtifacts(ctx, read, &result); err != nil {
		return zero, err
	}
	deadline := soloWithdrawalMinimum(owner.expiresAt, current.Deadline)
	deadline = soloWithdrawalMinimum(deadline, time.UnixMicro(expiry))
	work, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err = soloIntegrityContextError(work); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	if publish != nil {
		if err = publish(work, result); err != nil {
			return zero, err
		}
	}
	if err = soloIntegrityContextError(work); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	// Keep the SQLite writer reservation through the synchronous sink. The Store
	// authority lock alone cannot fence another connection/process changing proof.
	if err = read.Commit(); err != nil {
		return zero, err
	}
	if err = soloIntegrityContextError(work); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	return result, nil
}
