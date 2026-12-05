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

// A resume acknowledges one immutable slice, not the target's future progress.
type SoloWithdrawalResumeReceipt = domain.SoloWithdrawalResumeReceipt

type SoloWithdrawalResumeEffect = domain.SoloWithdrawalResumeEffect

func (s *Store) ResumeSoloWithdrawal(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloResumeArguments, admission scopepolicy.Admission) (SoloWithdrawalResumeReceipt, error) {
	return s.resumeSoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, nil)
}
func (s *Store) ResumeSoloClientWithdrawal(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloResumeArguments, admission scopepolicy.Admission) (SoloWithdrawalResumeReceipt, error) {
	if token == "" {
		return SoloWithdrawalResumeReceipt{}, domain.Invalid("client credential required")
	}
	return s.resumeSoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, nil)
}

// Publication is synchronous; callbacks must not reenter Store.
func (s *Store) DeliverSoloWithdrawalResume(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloResumeArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalResumeReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.resumeSoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, publish)
	return err
}
func (s *Store) DeliverSoloClientWithdrawalResume(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloResumeArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalResumeReceipt) error) error {
	if token == "" || publish == nil {
		return domain.Invalid("credential and publication callback required")
	}
	_, err := s.resumeSoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, publish)
	return err
}

func (s *Store) soloResumeTargetProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, target string, expiry *time.Time) (soloWithdrawalCommandStep, string, error) {
	var digest string
	if err := tx.QueryRowContext(ctx, `SELECT request_digest FROM solo_commands WHERE command_id=? AND operation='withdraw.apply' AND core_id=? AND principal=? AND binding_kind=? AND binding_id=? AND project_scope=?`, target, s.identity, owner.principal, owner.kind, owner.binding, owner.selector.CurrentProject).Scan(&digest); err != nil {
		return soloWithdrawalCommandStep{}, "", domain.Fail("not_found", "withdrawal command unavailable")
	}
	step, err := s.soloWithdrawalCommandProof(ctx, tx, owner, target, digest)
	if err != nil {
		return step, "", err
	}
	if _, err = s.soloWithdrawalCommandPostProof(ctx, tx, owner, target, step, expiry); err != nil {
		return step, "", err
	}
	_, plan, err := s.soloWithdrawalRetainedPlan(ctx, tx, owner, target, expiry)
	if err != nil {
		return step, "", err
	}
	// A retry is still an original-operation decision: read-only proof must
	// not silently replace the source write/relation authority of withdrawal.
	for _, effect := range plan.Effects {
		if err = s.soloWithdrawalSources(ctx, tx, owner, effect.Sources, expiry, effect.Kind == "edge"); err != nil {
			return step, "", err
		}
	}
	return step, digest, nil
}

func soloResumeEffects(ctx context.Context, tx *sql.Tx, target string, start, end int64) ([]SoloWithdrawalResumeEffect, error) {
	if start < 1 || end < start || end-start > 16 {
		return nil, soloCompensationRecovery()
	}
	rows, err := tx.QueryContext(ctx, `SELECT effect_ordinal,event_id,resulting_revision FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal>=? AND effect_ordinal<? ORDER BY effect_ordinal`, target, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SoloWithdrawalResumeEffect{}
	for rows.Next() {
		var v SoloWithdrawalResumeEffect
		if err = rows.Scan(&v.EffectOrdinal, &v.EventID, &v.ResultingRevision); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

// Prove the own receipt only after current target source authority. The linked
// historical target step can remain valid while a later resume advances it.
func (s *Store) soloResumeProof(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id, digest, target string, expiry *time.Time) (SoloWithdrawalResumeReceipt, error) {
	var zero SoloWithdrawalResumeReceipt
	if _, _, err := s.soloResumeTargetProof(ctx, tx, owner, target, expiry); err != nil {
		return zero, err
	}
	var request, core, principal, kind, binding, project, operation, got string
	var epoch, at int64
	err := tx.QueryRowContext(ctx, `SELECT request_payload_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,policy_epoch,admitted_at FROM solo_commands WHERE command_id=?`, id).Scan(&request, &core, &principal, &kind, &binding, &project, &operation, &got, &epoch, &at)
	if err != nil || core != s.identity || principal != owner.principal || kind != owner.kind || binding != owner.binding || project != owner.selector.CurrentProject || operation != "command.resume" || got != digest {
		return zero, domain.Fail("conflict", "resume command identity or request changed")
	}
	sealed, sources, err := s.soloSealPayload(ctx, tx, owner, request, epoch, expiry)
	if err != nil || sealed != digest || len(sources) != 0 {
		return zero, soloCompensationRecovery()
	}
	var number, cursor, stepEpoch, occurred int64
	var previous sql.NullString
	var hash, state, post, result string
	err = tx.QueryRowContext(ctx, `SELECT s.step,s.previous_digest,s.step_digest,s.state,s.next_effect_ordinal,s.policy_epoch,s.postcondition_payload_id,s.result_payload_id,s.occurred_at FROM solo_command_steps s JOIN solo_command_initial_steps i ON i.command_id=s.command_id AND i.step=s.step WHERE s.command_id=?`, id).Scan(&number, &previous, &hash, &state, &cursor, &stepEpoch, &post, &result, &occurred)
	var count int
	if err != nil || number != 1 || previous.Valid || state != "complete" || cursor != 1 || stepEpoch != epoch || occurred < at {
		return zero, soloCompensationRecovery()
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_command_steps WHERE command_id=?`, id).Scan(&count); err != nil || count != 1 {
		return zero, soloCompensationRecovery()
	}
	row := map[string]any{"command_id": id, "step": number, "previous_digest": nil, "state": state, "next_effect_ordinal": cursor, "policy_epoch": stepEpoch, "postcondition_payload_id": post, "result_payload_id": result, "occurred_at": occurred}
	raw, _ := json.Marshal(row)
	if soloDigest(raw) != hash {
		return zero, soloCompensationRecovery()
	}
	var postDigest, resultDigest string
	for index, payload := range []string{post, result} {
		var d string
		d, sources, err = s.soloSealPayload(ctx, tx, owner, payload, epoch, expiry)
		if err != nil || len(sources) != 0 {
			return zero, soloCompensationRecovery()
		}
		if index == 0 {
			postDigest = d
		} else {
			resultDigest = d
		}
	}
	if postDigest != resultDigest {
		return zero, soloCompensationRecovery()
	}
	proofOwner := owner
	proofOwner.epoch = epoch
	var receipt SoloWithdrawalResumeReceipt
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, result, &receipt); err != nil {
		return zero, err
	}
	if receipt.CommandID != id || receipt.TargetCommandID != target || receipt.Progress.CommandID != target || receipt.TargetStep < 1 || receipt.StartEffectOrdinal < 1 || receipt.Progress.NextEffectOrdinal < receipt.StartEffectOrdinal || receipt.Progress.NextEffectOrdinal-receipt.StartEffectOrdinal > 16 {
		return zero, soloCompensationRecovery()
	}
	var startCursor int64
	var startDigest string
	if err = tx.QueryRowContext(ctx, `SELECT next_effect_ordinal,step_digest FROM solo_command_steps WHERE command_id=? AND step=?`, target, receipt.StartTargetStep).Scan(&startCursor, &startDigest); err != nil || startCursor != receipt.StartEffectOrdinal || startDigest != receipt.StartTargetStepDigest || receipt.TargetStep < receipt.StartTargetStep || receipt.TargetStep-receipt.StartTargetStep != receipt.Progress.NextEffectOrdinal-receipt.StartEffectOrdinal {
		return zero, soloCompensationRecovery()
	}
	var targetDigest, targetResult string
	var targetEpoch int64
	if err = tx.QueryRowContext(ctx, `SELECT step_digest,result_payload_id,policy_epoch FROM solo_command_steps WHERE command_id=? AND step=?`, target, receipt.TargetStep).Scan(&targetDigest, &targetResult, &targetEpoch); err != nil || targetDigest != receipt.TargetStepDigest {
		return zero, soloCompensationRecovery()
	}
	proofOwner.epoch = targetEpoch
	var retained SoloWithdrawalCommandReceipt
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, targetResult, &retained); err != nil || retained != receipt.Progress {
		return zero, soloCompensationRecovery()
	}
	effects, err := soloResumeEffects(ctx, tx, target, receipt.StartEffectOrdinal, receipt.Progress.NextEffectOrdinal)
	if err != nil || !reflect.DeepEqual(effects, receipt.Effects) {
		return zero, soloCompensationRecovery()
	}
	return receipt, nil
}

func (s *Store) resumeSoloWithdrawal(ctx context.Context, principal, binding, token string, selector scopepolicy.Selector, id string, args domain.SoloResumeArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalResumeReceipt) error) (SoloWithdrawalResumeReceipt, error) {
	var zero SoloWithdrawalResumeReceipt
	if admission == nil || domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(args.TargetCommandID) != nil || id == args.TargetCommandID || (token == "" && (principal == "" || binding == "")) {
		return zero, domain.Invalid("trusted resume identity, command and target required")
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer g.close()
	owner := soloIntakeAdmission{principal: principal, binding: binding, token: token, selector: selector}
	owner, _, _, expiry, err := s.correctAuthority(ctx, g.tx, owner, nil, 0)
	if err != nil {
		return zero, err
	}
	work, err := g.arm(expiry)
	if err != nil {
		return zero, err
	}
	original := owner
	at := time.Now().UnixMicro()
	requestValue := map[string]any{"version": domain.SoloOperationsVersion, "operation": "command.resume", "selector": selector, "arguments": args, "command_id": id}
	request, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, at, requestValue)
	if err != nil {
		return zero, err
	}
	var exists string
	err = g.tx.QueryRowContext(work, `SELECT request_digest FROM solo_commands WHERE command_id=?`, id).Scan(&exists)
	if err == nil {
		result, e := s.soloResumeProof(work, g.tx, owner, id, request.Digest, args.TargetCommandID, &expiry)
		if e != nil {
			return zero, e
		}
		if e = g.narrowExpiry(expiry); e != nil {
			return zero, e
		}
		return s.soloResumeFinish(ctx, g, owner, request.Digest, result, publish)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	start, targetDigest, err := s.soloResumeTargetProof(work, g.tx, owner, args.TargetCommandID, &expiry)
	if err != nil {
		return zero, err
	}
	if err = g.narrowExpiry(expiry); err != nil {
		return zero, err
	}
	fence := func() error {
		fresh, _, _, deadline, e := s.correctAuthority(work, g.tx, owner, &original, owner.epoch)
		if e != nil {
			return e
		}
		owner = fresh
		return g.narrowExpiry(deadline)
	}
	admit := func(value any) error {
		if e := fence(); e != nil {
			return e
		}
		if e := admitAuthorization(work, admission, value); e != nil {
			return e
		}
		return fence()
	}
	var grantID, grantRevision any
	if owner.kind == "client" {
		grantID, grantRevision = owner.grant.ID, owner.grant.Revision
	}
	command := map[string]any{"command_id": id, "core_id": s.identity, "principal": owner.principal, "binding_kind": owner.kind, "binding_id": owner.binding, "project_scope": selector.CurrentProject, "operation": "command.resume", "request_digest": request.Digest, "request_payload_id": request.ID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": original.epoch, "admitted_at": at}
	// The original client grant's epoch is still live here. A target inverse may
	// advance the canonical epoch, so admission cannot be deferred until afterward.
	if err = admit(request); err != nil {
		return zero, err
	}
	if err = admit(command); err != nil {
		return zero, err
	}
	if err = insertSoloPayload(work, g.tx, request); err != nil {
		return zero, err
	}
	if _, err = g.tx.ExecContext(work, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,'command.resume',?,?,?,?,?,?)`, id, s.identity, owner.principal, owner.kind, owner.binding, selector.CurrentProject, request.Digest, request.ID, grantID, grantRevision, original.epoch, at); err != nil {
		return zero, err
	}
	progress, fresh, err := s.soloWithdrawalExecuteBatch(work, g, owner, args.TargetCommandID, targetDigest, admission)
	if err != nil {
		return zero, err
	}
	owner = fresh
	end, _, err := s.soloResumeTargetProof(work, g.tx, owner, args.TargetCommandID, &expiry)
	if err != nil {
		return zero, err
	}
	if err = g.narrowExpiry(expiry); err != nil {
		return zero, err
	}
	effects, err := soloResumeEffects(work, g.tx, args.TargetCommandID, start.Cursor, end.Cursor)
	if err != nil {
		return zero, err
	}
	result := SoloWithdrawalResumeReceipt{CommandID: id, TargetCommandID: args.TargetCommandID, StartTargetStep: start.Number, StartTargetStepDigest: start.Digest, StartEffectOrdinal: start.Cursor, TargetStep: end.Number, TargetStepDigest: end.Digest, Progress: progress, Effects: effects}
	completed := max(at, time.Now().UnixMicro())
	post, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, original.epoch, completed, result)
	if err != nil {
		return zero, err
	}
	receipt, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, original.epoch, completed, result)
	if err != nil {
		return zero, err
	}
	row := map[string]any{"command_id": id, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": original.epoch, "postcondition_payload_id": post.ID, "result_payload_id": receipt.ID, "occurred_at": completed}
	raw, _ := json.Marshal(row)
	row["step_digest"] = soloDigest(raw)
	for _, p := range []soloPayload{post, receipt} {
		if err = admit(p); err != nil {
			return zero, err
		}
		if err = insertSoloPayload(work, g.tx, p); err != nil {
			return zero, err
		}
	}
	if err = admit(map[string]any{"step": row, "initial_step": map[string]any{"command_id": id, "step": 1}}); err != nil {
		return zero, err
	}
	if _, err = g.tx.ExecContext(work, `INSERT INTO solo_command_steps(command_id,step,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at) VALUES(?,1,?,'complete',1,?,?,?,?)`, id, row["step_digest"], original.epoch, post.ID, receipt.ID, completed); err != nil {
		return zero, err
	}
	if _, err = g.tx.ExecContext(work, `INSERT INTO solo_command_initial_steps(command_id,step) VALUES(?,1)`, id); err != nil {
		return zero, err
	}
	retained, err := s.soloResumeProof(work, g.tx, owner, id, request.Digest, args.TargetCommandID, &expiry)
	if err != nil || !reflect.DeepEqual(retained, result) {
		if err == nil {
			err = soloCompensationRecovery()
		}
		return zero, err
	}
	if err = g.narrowExpiry(expiry); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return s.soloResumeFinish(ctx, g, owner, request.Digest, result, publish)
}

func (s *Store) soloResumeFinish(ctx context.Context, g *leaseTransaction, owner soloIntakeAdmission, digest string, result SoloWithdrawalResumeReceipt, publish func(context.Context, SoloWithdrawalResumeReceipt) error) (SoloWithdrawalResumeReceipt, error) {
	var zero SoloWithdrawalResumeReceipt
	if err := g.commit(); err != nil {
		return zero, err
	}
	if err := g.close(); err != nil {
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
	retained, err := s.soloResumeProof(ctx, read, fresh, result.CommandID, digest, result.TargetCommandID, &fresh.expiresAt)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(retained, result) {
		return zero, soloCompensationRecovery()
	}
	deadline := soloWithdrawalMinimum(owner.expiresAt, fresh.expiresAt)
	work, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	check := func() error {
		if e := work.Err(); e != nil {
			return e
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return nil
	}
	if err = check(); err != nil {
		return zero, err
	}
	if publish != nil {
		if err = publish(work, result); err != nil {
			return zero, err
		}
	}
	if err = check(); err != nil {
		return zero, err
	}
	if err = read.Commit(); err != nil {
		return zero, err
	}
	if err = check(); err != nil {
		return zero, err
	}
	return result, nil
}
