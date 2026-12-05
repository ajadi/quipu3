package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// The accepted inverse is appended, never run through ordinary state transitions.
// The caller owns the leased transaction and its final authority/commit fence.
func (s *Store) applySoloStateCompensation(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, r soloCompensationApplyRequest) (soloCompensationApplyResult, error) {
	var zero soloCompensationApplyResult
	if tx == nil || r.Admission == nil || domain.ValidateSoloID(r.CommandID) != nil || domain.ValidateSoloID(r.EffectID) != nil || r.EffectOrdinal < 1 {
		return zero, domain.Invalid("trusted state compensation admission required")
	}
	step, preview, err := s.soloCompensationAccepted(ctx, tx, owner, r)
	if err != nil {
		return zero, err
	}
	owner, _, _, deadline, err := s.correctAuthority(ctx, tx, owner, &owner, owner.epoch)
	if err != nil {
		return zero, err
	}
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, func(v time.Time) error { deadline = soloWithdrawalMinimum(deadline, v); return nil })
	fence := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, _, _, _, err := s.correctAuthority(ctx, tx, owner, &owner, owner.epoch); err != nil {
			return err
		}
		if err := s.soloWithdrawalSources(ctx, tx, owner, r.Effect.Sources, &deadline, false); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return domain.Fail("policy_rejected", "state compensation lease expired")
		}
		return nil
	}
	if err = fence(); err != nil {
		return zero, err
	}
	target := r.Effect.Target
	if r.Effect.Kind != "state" || target.Kind != "state" || target.ProjectScope != owner.selector.CurrentProject || r.Effect.OriginKind != "intake" {
		return zero, soloCompensationRecovery()
	}
	head, err := soloCompensationHead(r.Heads, r.Effect.TargetRefID, target)
	if err != nil {
		return zero, err
	}
	proofOwner := owner
	proofOwner.id = r.Effect.SessionID
	original, err := s.soloTypedEffect(ctx, tx, proofOwner, r.Effect.SessionOrdinal)
	if err != nil {
		return zero, err
	}
	if original.origin != r.Effect.OriginID || original.target != target || original.revision != r.Effect.TargetRevision {
		return zero, soloCompensationRecovery()
	}
	plan, err := s.soloTypedState(ctx, tx, proofOwner, original)
	if err != nil {
		return zero, err
	}
	inverse, ok := plan.Inverse.(soloTypedInverse)
	var retained soloTypedInverse
	if !ok || inverse.State == nil || soloCompensationDecode(r.Effect.Inverse, &retained) != nil || !reflect.DeepEqual(inverse, retained) || plan.Disposition != "apply" || plan.ExpectedHead != head {
		return zero, domain.Fail("conflict", "accepted state inverse changed")
	}
	frontier, ok := plan.Frontier.(soloStateFrontier)
	if !ok || frontier.Current.Revision != head || head >= 1<<31-1 {
		return zero, soloCompensationRecovery()
	}
	var tail int64
	if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(rowid),0) FROM intake_events").Scan(&tail); err != nil {
		return zero, err
	}
	if tail != frontier.Cursor {
		// Retryable: an admitted, not yet processed intake event is ahead of the
		// proven frontier; processing it first may make the inverse a conflict.
		return zero, domain.Fail("busy", "state tail must be fully processed before compensation")
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	change := intake.StateCompensation{CommandID: r.CommandID, PreviewID: preview, EffectOrdinal: r.EffectOrdinal, OriginalReceiptID: original.origin, Kind: target.StateKind, EntityID: target.EntityID, ExpectedRevision: head, Revision: head + 1, Present: inverse.State.Present, Status: inverse.State.Status, Detail: inverse.State.Detail}
	body, err := json.Marshal(change)
	if err != nil {
		return zero, err
	}
	envelope := intake.Envelope{EnvelopeVersion: 1, EventID: r.EffectID, EventType: "state.compensation/1", Actor: intake.Actor{Kind: "service", ID: "quipu-solo", Authority: "asserted"}, OccurredAt: at.Format(time.RFC3339Nano), ContextHints: &intake.Hints{Project: strings.TrimPrefix(target.ProjectScope, "project:")}, Provenance: intake.Provenance{Version: 1, Origin: "solo.withdraw.apply"}, Payload: body}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return zero, err
	}
	parsed, err := intake.Parse(raw)
	if err != nil {
		return zero, err
	}
	after := *inverse.State
	after.Revision, after.Sequence, after.UpdatedAt = head+1, tail+1, at.UnixMicro()
	proof := soloCompensationStateReceipt{Version: "solo-compensation-state/v1", CommandID: r.CommandID, EffectOrdinal: r.EffectOrdinal, EventID: r.EffectID, Target: target, OriginalReceiptID: original.origin, Before: frontier.Current, After: after}
	sources := slices.Clone(r.Effect.Sources)
	sources = append(sources, soloPayloadSource{TargetRefID: r.Effect.TargetRefID, Revision: after.Revision, Role: "privacy"})
	payload, err := newSoloSourcedPayload(s.identity, owner.principal, target.ProjectScope, step.Epoch, at.UnixMicro(), proof, sources)
	if err != nil {
		return zero, err
	}
	candidate := map[string]any{"receipt": proof, "envelope": parsed.Envelope, "result": payload, "source": "solo:" + r.CommandID, "outboxes": IntakeConsumers, "checkpoint": after.Sequence, "principal": owner.principal, "policy_epoch": owner.epoch}
	if err = admitAuthorization(ctx, r.Admission, candidate); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	scopes, _ := json.Marshal([]string{target.ProjectScope})
	inserted, err := tx.ExecContext(ctx, `INSERT INTO intake_events(receipt_id,source_namespace,event_id,event_type,fingerprint,envelope,scopes,occurred_at,observed_at,correlation_id,causation_id) VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL)`, r.EffectID, "solo:"+r.CommandID, r.EffectID, "state.compensation/1", parsed.Fingerprint, string(parsed.Canonical), string(scopes), at.UnixMicro(), at.UnixMicro())
	if err != nil {
		return zero, err
	}
	seq, err := inserted.LastInsertId()
	if err != nil || seq != after.Sequence {
		return zero, soloCompensationRecovery()
	}
	if err = projectIntakeEvidence(ctx, tx, "solo:"+r.CommandID, r.EffectID, parsed, scopes, at); err != nil {
		return zero, err
	}
	for _, consumer := range IntakeConsumers {
		if _, err = tx.ExecContext(ctx, `INSERT INTO intake_outbox(receipt_id,consumer,sequence,delivered_at) VALUES(?,?,?,?)`, r.EffectID, consumer, seq, at.UnixMicro()); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO state_authority(receipt_id,principal,project_scope,policy_epoch,fingerprint,admitted_at) VALUES(?,?,?,?,?,?)`, r.EffectID, owner.principal, target.ProjectScope, owner.epoch, parsed.Fingerprint, at.UnixMicro()); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO state_effects(sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at) VALUES(?,?,?,?,?,?,'accepted',?,?)`, seq, r.EffectID, target.ProjectScope, target.StateKind, target.EntityID, after.Revision, parsed.Fingerprint, at.UnixMicro()); err != nil {
		return zero, err
	}
	updated, err := tx.ExecContext(ctx, `UPDATE state_projection SET revision=?,status=?,detail=?,source_sequence=?,updated_at=? WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND source_sequence=? AND updated_at=? AND status=? AND detail=?`, after.Revision, after.Status, after.Detail, seq, at.UnixMicro(), target.ProjectScope, target.StateKind, target.EntityID, head, frontier.Current.Sequence, frontier.Current.UpdatedAt, frontier.Current.Status, frontier.Current.Detail)
	if err != nil {
		return zero, err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return zero, domain.Fail("conflict", "state compensation head changed")
	}
	updated, err = tx.ExecContext(ctx, `UPDATE state_checkpoint SET sequence=?,updated_at=? WHERE singleton=1 AND sequence=?`, seq, at.UnixMicro(), frontier.Cursor)
	if err != nil {
		return zero, err
	}
	n, err = updated.RowsAffected()
	if err != nil || n != 1 {
		return zero, soloCompensationRecovery()
	}
	if err = insertSoloPayload(ctx, tx, payload); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_compensation_receipts(command_id,effect_ordinal,preview_id,event_id,target_ref_id,resulting_revision,result_payload_id) VALUES(?,?,?,?,?,?,?)`, r.CommandID, r.EffectOrdinal, preview, r.EffectID, r.Effect.TargetRefID, after.Revision, payload.ID); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return soloCompensationApplyResult{Target: target, Before: head, After: after.Revision, EventID: r.EffectID, ResultPayloadID: payload.ID, Heads: []soloWithdrawalHead{{TargetRefID: r.Effect.TargetRefID, Target: target, Revision: after.Revision}}}, nil
}
