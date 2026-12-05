package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// A withdrawal's chain has an admission barrier before any compensating writes.
// It cannot use the session-seal chain, whose only intermediate state is running.
type soloWithdrawalCommandStep struct {
	Number, Cursor, Epoch, At       int64
	Digest, State, PostID, ResultID string
}

// Read the accepted manifest rather than planning a new withdrawal after an
// inverse has changed its own heads. Every sourced payload is authorized before
// any source-free aggregate postcondition is decoded.
func (s *Store) soloWithdrawalRetainedPlan(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, commandID string, publicationExpiry ...*time.Time) (string, soloWithdrawalPlan, error) {
	var plan soloWithdrawalPlan
	var preview, witnessID, selectorID, coverage, digest, frontier string
	var epoch int64
	var count int
	err := tx.QueryRowContext(ctx, `SELECT c.preview_id,p.witness_payload_id,p.selector_payload_id,z.coverage_payload_id,z.manifest_count,z.manifest_digest,z.dependency_frontier_digest,c.policy_epoch FROM solo_commands c JOIN solo_previews p ON p.preview_id=c.preview_id JOIN solo_preview_seals z ON z.preview_id=c.preview_id WHERE c.command_id=? AND c.operation='withdraw.apply'`, commandID).Scan(&preview, &witnessID, &selectorID, &coverage, &count, &digest, &frontier, &epoch)
	if err != nil || count < 0 {
		return "", plan, soloCompensationRecovery()
	}
	proofOwner := owner
	proofOwner.epoch = epoch
	type entry struct {
		id    string
		epoch int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.payload_id,p.policy_epoch FROM solo_preview_effects e JOIN solo_payloads p ON p.payload_id=e.payload_id WHERE e.preview_id=? ORDER BY e.ordinal`, preview)
	if err != nil {
		return "", plan, err
	}
	entries := []entry{}
	for rows.Next() {
		var v entry
		if err = rows.Scan(&v.id, &v.epoch); err != nil {
			rows.Close()
			return "", plan, err
		}
		entries = append(entries, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return "", plan, err
	}
	if len(entries) != count {
		return "", plan, soloCompensationRecovery()
	}
	// Authorize the entire closure before reading even the aggregate witness.
	for _, v := range entries {
		if v.epoch != epoch {
			return "", plan, soloCompensationRecovery()
		}
		if _, _, err = s.soloSealPayload(ctx, tx, owner, v.id, epoch, publicationExpiry...); err != nil {
			return "", plan, err
		}
	}
	for _, id := range []string{witnessID, selectorID, coverage} {
		if _, _, err = s.soloSealPayload(ctx, tx, owner, id, epoch, publicationExpiry...); err != nil {
			return "", plan, err
		}
	}
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, witnessID, &plan.Witness); err != nil {
		return "", plan, err
	}
	var args domain.SoloWithdrawPreviewArguments
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, selectorID, &args); err != nil {
		return "", plan, err
	}
	if !reflect.DeepEqual(args, plan.Witness.Arguments) || !reflect.DeepEqual(owner.selector, plan.Witness.Selector) || plan.Witness.Epoch != epoch {
		return "", plan, soloCompensationRecovery()
	}
	plan.Effects = []soloWithdrawalEffect{}
	frontiers := []json.RawMessage{}
	for _, v := range entries {
		var e soloWithdrawalEffect
		if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, v.id, &e); err != nil {
			return "", plan, err
		}
		if e.Target.Validate() != nil || e.ExpectedHead < 1 || e.TargetRevision < 1 || (e.Disposition != "apply" && e.Disposition != "preserve") {
			return "", plan, soloCompensationRecovery()
		}
		plan.Effects = append(plan.Effects, e)
		frontiers = append(frontiers, e.Frontier)
	}
	raw, _ := json.Marshal(plan.Effects)
	f, _ := json.Marshal(frontiers)
	if len(raw) > 262144 || count != plan.Witness.Count || digest != plan.Witness.Digest || frontier != plan.Witness.FrontierDigest || soloDigest(raw) != digest || soloDigest(f) != frontier {
		return "", plan, soloCompensationRecovery()
	}
	if err = s.soloWithdrawalProjection(ctx, tx, proofOwner, preview, plan, true); err != nil {
		return "", plan, err
	}
	return preview, plan, nil
}

func (s *Store) soloWithdrawalCommandPostProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, commandID string, step soloWithdrawalCommandStep, publicationExpiry ...*time.Time) (soloWithdrawalPostcondition, error) {
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, func(v time.Time) error {
		for _, dst := range publicationExpiry {
			if dst != nil {
				*dst = soloWithdrawalMinimum(*dst, v)
			}
		}
		return nil
	})
	var zero soloWithdrawalPostcondition
	preview, plan, err := s.soloWithdrawalRetainedPlan(ctx, tx, owner, commandID, publicationExpiry...)
	if err != nil {
		return zero, err
	}
	if step.Cursor > 1 && owner.epoch != step.Epoch {
		return zero, domain.Fail("conflict", "withdrawal policy changed outside the command")
	}
	if _, _, err = s.soloSealPayload(ctx, tx, owner, step.PostID, step.Epoch, publicationExpiry...); err != nil {
		return zero, err
	}
	proofOwner := owner
	proofOwner.epoch = step.Epoch
	var post soloWithdrawalPostcondition
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, step.PostID, &post); err != nil {
		return zero, err
	}
	expected, err := soloWithdrawalInitialPost(preview, plan)
	if err != nil {
		return zero, err
	}
	if step.Cursor == 1 {
		// Prior to any inverse, replanning proves both complete canonical history
		// and the dependency frontier; accepted commands do not expire with previews.
		current, e := s.soloWithdrawalPlan(ctx, tx, owner, plan.Witness.Arguments)
		if e != nil {
			return zero, e
		}
		// Renewed grants authorize this read without rewriting the immutable
		// admission witness. Only its authorization coordinates may differ;
		// canonical history, selector and dependency frontier must still match.
		comparison := current.Witness
		comparison.Epoch = plan.Witness.Epoch
		comparison.GrantID = plan.Witness.GrantID
		comparison.GrantRevision = plan.Witness.GrantRevision
		normalized, e := s.soloWithdrawalResumeFrontiers(ctx, tx, owner, current.Effects, plan.Effects)
		if e != nil {
			return zero, e
		}
		frontiers := make([]json.RawMessage, 0, len(normalized))
		for _, effect := range normalized {
			frontiers = append(frontiers, effect.Frontier)
		}
		raw, _ := json.Marshal(normalized)
		frontierRaw, _ := json.Marshal(frontiers)
		comparison.Digest = soloDigest(raw)
		comparison.FrontierDigest = soloDigest(frontierRaw)
		if !reflect.DeepEqual(comparison, plan.Witness) || !reflect.DeepEqual(normalized, plan.Effects) {
			return zero, domain.Fail("conflict", "withdrawal dependency frontier changed")
		}
		for _, limit := range publicationExpiry {
			if limit != nil {
				*limit = soloWithdrawalMinimum(*limit, current.Deadline)
			}
		}
	} else {
		// Completed inverse receipts are the only allowed source of changed heads.
		// Their sealed payload binds the exact canonical event and before/after images.
		for i, effect := range plan.Effects {
			if int64(i+1) >= step.Cursor || effect.Disposition != "apply" {
				continue
			}
			var resultID, eventID string
			var revision, epoch int64
			if err = tx.QueryRowContext(ctx, `SELECT r.result_payload_id,r.event_id,r.resulting_revision,p.policy_epoch FROM solo_compensation_receipts r JOIN solo_payloads p ON p.payload_id=r.result_payload_id WHERE r.command_id=? AND r.preview_id=? AND r.effect_ordinal=? AND r.target_ref_id=?`, commandID, preview, i+1, effect.TargetRefID).Scan(&resultID, &eventID, &revision, &epoch); err != nil {
				return zero, soloCompensationRecovery()
			}
			if _, _, err = s.soloSealPayload(ctx, tx, owner, resultID, epoch, publicationExpiry...); err != nil {
				return zero, err
			}
			proofOwner.epoch = epoch
			if effect.Target.Kind == "state" {
				var receipt soloCompensationStateReceipt
				if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, resultID, &receipt); err != nil {
					return zero, err
				}
				if receipt.Version != "solo-compensation-state/v1" || receipt.CommandID != commandID || receipt.EffectOrdinal != int64(i+1) || receipt.EventID != eventID || receipt.Target != effect.Target || receipt.OriginalReceiptID != effect.OriginID || receipt.After.Revision != revision || revision <= effect.ExpectedHead {
					return zero, soloCompensationRecovery()
				}
				proof := soloStateCompensationProof{ctx: ctx, tx: tx, remaining: stateRetentionEvents, images: map[int64]soloStateImage{}}
				image, e := proof.image(effect.Target, receipt.After.Sequence)
				if e != nil || image != receipt.After {
					return zero, soloCompensationRecovery()
				}
				for j := range expected.Heads {
					if expected.Heads[j].TargetRefID == effect.TargetRefID {
						if revision != expected.Heads[j].Revision+1 {
							return zero, soloCompensationRecovery()
						}
						expected.Heads[j].Revision = revision
					}
				}
				continue
			}
			var receipt soloCompensationAtomReceipt
			if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, resultID, &receipt); err != nil {
				return zero, err
			}
			if receipt.Version != "solo-compensation-atom/v1" || receipt.CommandID != commandID || receipt.EffectOrdinal != int64(i+1) || receipt.EventID != eventID || receipt.Target != effect.Target || receipt.After.ID != effect.Target.ID || receipt.After.Revision != revision || revision <= effect.ExpectedHead {
				return zero, soloCompensationRecovery()
			}
			canonical, e := soloCompensationEvent(ctx, tx, effect.Target.ID, revision)
			if e != nil || canonical.id != eventID || canonical.command != commandID || !soloCompensationSameAtom(canonical.atom, receipt.After) {
				return zero, soloCompensationRecovery()
			}
			prior, e := soloCompensationEvent(ctx, tx, effect.Target.ID, revision-1)
			if e != nil || !soloCompensationSameAtom(prior.atom, receipt.Before) {
				return zero, soloCompensationRecovery()
			}
			for j := range expected.Heads {
				if expected.Heads[j].TargetRefID == effect.TargetRefID {
					if revision != expected.Heads[j].Revision+1 {
						return zero, soloCompensationRecovery()
					}
					expected.Heads[j].Revision = revision
				}
			}
		}
		for _, h := range expected.Heads {
			var revision int64
			if h.Target.Kind == "atom" || h.Target.Kind == "relation" {
				if err = tx.QueryRowContext(ctx, `SELECT revision FROM atoms WHERE id=?`, h.Target.ID).Scan(&revision); err != nil {
					return zero, err
				}
			} else if h.Target.Kind == "state" {
				cursor, _, e := stateCheckpoint(ctx, tx)
				if e != nil {
					return zero, e
				}
				view, e := readStateView(ctx, tx, h.Target.ProjectScope, h.Target.StateKind, h.Target.EntityID, cursor, time.Now().UTC(), func() error { return ctx.Err() })
				if e != nil || (view.Availability != "current" && view.Availability != "absent") {
					return zero, soloCompensationRecovery()
				}
				revision = view.Revision
			} else {
				return zero, soloCompensationRecovery()
			}
			if revision != h.Revision {
				return zero, domain.Fail("conflict", "withdrawal target changed outside the command")
			}
		}
	}
	if !reflect.DeepEqual(post, expected) {
		return zero, soloCompensationRecovery()
	}
	return post, nil
}

type soloWithdrawalRetainedStep struct {
	soloWithdrawalCommandStep
	Previous sql.NullString
}

func soloWithdrawalStepDigest(commandID string, v soloWithdrawalRetainedStep) string {
	var previous any
	if v.Previous.Valid {
		previous = v.Previous.String
	}
	raw, _ := json.Marshal(map[string]any{
		"command_id": commandID, "step": v.Number, "previous_digest": previous,
		"state": v.State, "next_effect_ordinal": v.Cursor, "policy_epoch": v.Epoch,
		"postcondition_payload_id": v.PostID, "result_payload_id": v.ResultID,
		"occurred_at": v.At,
	})
	return soloDigest(raw)
}

func soloWithdrawalChainValid(commandID string, steps []soloWithdrawalRetainedStep, epoch, admitted, count int64) bool {
	if len(steps) == 0 || epoch < 1 || admitted < 1 || count < 0 {
		return false
	}
	barrier := false
	for i, v := range steps {
		if v.Number != int64(i+1) || v.Cursor < 1 || v.Cursor > count+1 || v.Epoch < 1 || v.At < admitted ||
			v.Digest != soloWithdrawalStepDigest(commandID, v) || domain.ValidateSoloID(v.PostID) != nil || domain.ValidateSoloID(v.ResultID) != nil {
			return false
		}
		switch v.State {
		case "accepted", "barrier_committed", "running", "suspended", "recovery_required", "complete", "failed":
		default:
			return false
		}
		if i == 0 {
			if v.Previous.Valid || v.State != "accepted" || v.Cursor != 1 || v.Epoch != epoch {
				return false
			}
		} else {
			p := steps[i-1]
			if !v.Previous.Valid || v.Previous.String != p.Digest || p.State == "complete" || p.State == "failed" ||
				v.Cursor < p.Cursor || v.Cursor-p.Cursor > 16 || v.Epoch < p.Epoch || v.At < p.At {
				return false
			}
			if p.State == "accepted" && v.State != "barrier_committed" && v.State != "suspended" && v.State != "recovery_required" && v.State != "failed" {
				return false
			}
			if (p.State == "suspended" || p.State == "recovery_required") && v.State != "barrier_committed" && v.State != "running" && v.State != "suspended" && v.State != "recovery_required" && v.State != "failed" {
				return false
			}
		}
		if (v.State == "running" || v.State == "complete") && !barrier || v.State == "complete" && v.Cursor != count+1 {
			return false
		}
		barrier = barrier || v.State == "barrier_committed"
	}
	return true
}

// Authenticate retained bindings and the complete immutable chain before a
// caller loads command results. Fresh admission/source and postcondition checks
// remain mandatory in the caller; this proof does not grant mutation authority.
func (s *Store) soloWithdrawalCommandProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, commandID, wantDigest string) (soloWithdrawalCommandStep, error) {
	bad := domain.Fail("integrity_failure", "Solo withdrawal command proof is damaged")
	var zero soloWithdrawalCommandStep
	var requestID, operation, core, principal, kind, binding, project, digest, previewID string
	var epoch, admitted, count int64
	err := tx.QueryRowContext(ctx, `SELECT c.request_payload_id,c.operation,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.request_digest,c.preview_id,c.policy_epoch,c.admitted_at,z.manifest_count FROM solo_commands c JOIN solo_preview_seals z ON z.preview_id=c.preview_id WHERE c.command_id=?`, commandID).
		Scan(&requestID, &operation, &core, &principal, &kind, &binding, &project, &digest, &previewID, &epoch, &admitted, &count)
	if err != nil || operation != "withdraw.apply" || core != s.identity || principal != owner.principal || kind != owner.kind || binding != owner.binding || project != owner.selector.CurrentProject || digest != wantDigest {
		return zero, bad
	}
	got, sources, err := s.soloSealPayload(ctx, tx, owner, requestID, epoch)
	if err != nil || got != digest || len(sources) != 0 {
		return zero, bad
	}
	var initial int
	if err = tx.QueryRowContext(ctx, `SELECT step FROM solo_command_initial_steps WHERE command_id=?`, commandID).Scan(&initial); err != nil || initial != 1 {
		return zero, bad
	}
	rows, err := tx.QueryContext(ctx, `SELECT step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? ORDER BY step`, commandID)
	if err != nil {
		return zero, err
	}
	steps := []soloWithdrawalRetainedStep{}
	for rows.Next() {
		var v soloWithdrawalRetainedStep
		if err = rows.Scan(&v.Number, &v.Previous, &v.Digest, &v.State, &v.Cursor, &v.Epoch, &v.PostID, &v.ResultID, &v.At); err != nil {
			rows.Close()
			return zero, bad
		}
		steps = append(steps, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, err
	}
	if !soloWithdrawalChainValid(commandID, steps, epoch, admitted, count) {
		return zero, bad
	}
	for _, v := range steps {
		for _, id := range []string{v.PostID, v.ResultID} {
			if _, _, err = s.soloSealPayload(ctx, tx, owner, id, v.Epoch); err != nil {
				return zero, bad
			}
		}
		var missing int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND e.ordinal<? AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r WHERE r.command_id=? AND r.preview_id=e.preview_id AND r.effect_ordinal=e.ordinal AND r.target_ref_id=e.target_ref_id)`, previewID, v.Cursor, commandID).Scan(&missing); err != nil || missing != 0 {
			return zero, bad
		}
		if v.State == "barrier_committed" {
			if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND (NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision) OR EXISTS(SELECT 1 FROM solo_payload_sources p WHERE p.payload_id=e.payload_id AND p.role='support' AND NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=p.target_ref_id AND b.revision=p.revision)))`, previewID, commandID, commandID).Scan(&missing); err != nil || missing != 0 {
				return zero, bad
			}
		}
	}
	return steps[len(steps)-1].soloWithdrawalCommandStep, nil
}
