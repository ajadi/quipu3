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

// SoloWithdrawalCommandReceipt acknowledges durable admission, not execution.
type SoloWithdrawalCommandReceipt = domain.SoloWithdrawalCommandReceipt

type soloWithdrawalHead struct {
	TargetRefID string            `json:"target_ref_id"`
	Target      domain.SoloTarget `json:"target"`
	Revision    int64             `json:"revision"`
}

type soloWithdrawalPostcondition struct {
	Version        string                `json:"version"`
	PreviewID      string                `json:"preview_id"`
	Witness        soloWithdrawalWitness `json:"witness"`
	Heads          []soloWithdrawalHead  `json:"heads"`
	FrontierDigest string                `json:"dependency_frontier_digest"`
}

func (s *Store) ApplySoloWithdrawal(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloApplyArguments, admission scopepolicy.Admission) (SoloWithdrawalCommandReceipt, error) {
	return s.applySoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, nil)
}
func (s *Store) ApplySoloClientWithdrawal(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloApplyArguments, admission scopepolicy.Admission) (SoloWithdrawalCommandReceipt, error) {
	if token == "" {
		return SoloWithdrawalCommandReceipt{}, domain.Invalid("client credential required")
	}
	return s.applySoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, nil)
}

// Publication is synchronous under the authority fence; callbacks must not reenter Store.
func (s *Store) DeliverSoloWithdrawalApply(ctx context.Context, principal, binding string, selector scopepolicy.Selector, commandID string, args domain.SoloApplyArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalCommandReceipt) error) error {
	if publish == nil {
		return domain.Invalid("publication callback required")
	}
	_, err := s.applySoloWithdrawal(ctx, principal, binding, "", selector, commandID, args, admission, publish)
	return err
}
func (s *Store) DeliverSoloClientWithdrawalApply(ctx context.Context, token string, selector scopepolicy.Selector, commandID string, args domain.SoloApplyArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalCommandReceipt) error) error {
	if token == "" || publish == nil {
		return domain.Invalid("credential and publication callback required")
	}
	_, err := s.applySoloWithdrawal(ctx, "", "", token, selector, commandID, args, admission, publish)
	return err
}

// Header ownership is checked before decoding even the selector. The complete
// current plan then authorizes all transitive sources before witness disclosure.
func (s *Store) soloWithdrawalApplyPlan(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string) (soloWithdrawalPlan, error) {
	var zero soloWithdrawalPlan
	var selectorID, core, principal, kind, binding, project string
	var expires, epoch int64
	err := tx.QueryRowContext(ctx, `SELECT p.selector_payload_id,p.expires_at,c.core_id,c.principal,c.binding_kind,c.binding_id,c.project_scope,c.policy_epoch FROM solo_previews p JOIN solo_commands c USING(command_id) WHERE p.preview_id=? AND p.kind='withdrawal'`, id).Scan(&selectorID, &expires, &core, &principal, &kind, &binding, &project, &epoch)
	if err != nil || core != s.identity || principal != owner.principal || kind != owner.kind || binding != owner.binding || project != owner.selector.CurrentProject {
		return zero, domain.Fail("not_found", "withdrawal preview unavailable")
	}
	if time.Now().UnixMicro() >= expires {
		return zero, domain.Fail("conflict", "withdrawal preview expired")
	}
	// A preview minted under an earlier policy epoch is stale (SOLO-A07): report
	// the conflict before decoding its payloads, whose epoch-bound seals would
	// otherwise fail as damaged.
	if epoch != owner.epoch {
		return zero, domain.Fail("conflict", "withdrawal preview authority or expiry changed")
	}
	var args domain.SoloWithdrawPreviewArguments
	if err = s.soloWithdrawalDecode(ctx, tx, owner, selectorID, &args); err != nil {
		return zero, err
	}
	plan, err := s.soloWithdrawalPlan(ctx, tx, owner, args)
	if err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalWitnessProof(ctx, tx, owner, id, plan.Witness, &expires); err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalProjection(ctx, tx, owner, id, plan, true); err != nil {
		return zero, err
	}
	plan.Deadline = soloWithdrawalMinimum(plan.Deadline, time.UnixMicro(expires))
	return plan, nil
}

func soloWithdrawalInitialPost(id string, plan soloWithdrawalPlan) (soloWithdrawalPostcondition, error) {
	post := soloWithdrawalPostcondition{Version: "solo-withdrawal-postcondition/v1", PreviewID: id, Witness: plan.Witness, Heads: []soloWithdrawalHead{}, FrontierDigest: plan.Witness.FrontierDigest}
	heads := map[string]soloWithdrawalHead{}
	for _, e := range plan.Effects {
		head := soloWithdrawalHead{TargetRefID: e.TargetRefID, Target: e.Target, Revision: e.ExpectedHead}
		if previous, ok := heads[e.TargetRefID]; ok && previous != head {
			return post, soloCompensationRecovery()
		}
		heads[e.TargetRefID] = head
	}
	for _, head := range heads {
		post.Heads = append(post.Heads, head)
	}
	slices.SortFunc(post.Heads, func(a, b soloWithdrawalHead) int {
		if a.TargetRefID < b.TargetRefID {
			return -1
		}
		if a.TargetRefID > b.TargetRefID {
			return 1
		}
		return 0
	})
	return post, nil
}

func (s *Store) applySoloWithdrawal(ctx context.Context, principal, binding, token string, selector scopepolicy.Selector, commandID string, args domain.SoloApplyArguments, admission scopepolicy.Admission, publish func(context.Context, SoloWithdrawalCommandReceipt) error) (out SoloWithdrawalCommandReceipt, resultErr error) {
	var zero SoloWithdrawalCommandReceipt
	if admission == nil || domain.ValidateSoloID(commandID) != nil || domain.ValidateSoloID(args.PreviewID) != nil || token == "" && (!scopepolicy.Text(principal) || !scopepolicy.Text(binding) || len(binding) > 128) {
		return zero, domain.Invalid("withdrawal apply requires trusted identity and admission")
	}
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	requestContext := ctx
	defer func() {
		if resultErr != nil && requestContext.Err() != nil {
			out, resultErr = zero, requestContext.Err()
		}
	}()
	if err := s.lockClientReadAuthority(ctx); err != nil {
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
	now := time.Now().UTC().UnixMicro()
	request, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, map[string]any{"version": domain.SoloOperationsVersion, "operation": "withdraw.apply", "selector": selector, "arguments": args, "command_id": commandID})
	if err != nil {
		return zero, err
	}
	var op, digest, core, p, k, b, project, preview string
	err = tx.QueryRowContext(ctx, `SELECT operation,request_digest,core_id,principal,binding_kind,binding_id,project_scope,preview_id FROM solo_commands WHERE command_id=?`, commandID).Scan(&op, &digest, &core, &p, &k, &b, &project, &preview)
	existing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if existing && (op != "withdraw.apply" || digest != request.Digest || core != s.identity || p != owner.principal || k != owner.kind || b != owner.binding || project != selector.CurrentProject || preview != args.PreviewID) {
		return zero, domain.Fail("conflict", "command identity is already bound")
	}
	if existing {
		step, e := s.soloWithdrawalCommandProof(ctx, tx, owner, commandID, request.Digest)
		if e != nil {
			return zero, e
		}
		post, e := s.soloWithdrawalCommandPostProof(ctx, tx, owner, commandID, step, &owner.expiresAt)
		if e != nil {
			return zero, e
		}
		var receipt SoloWithdrawalCommandReceipt
		proofOwner := owner
		proofOwner.epoch = step.Epoch
		if e = s.soloWithdrawalDecode(ctx, tx, proofOwner, step.ResultID, &receipt); e != nil {
			return zero, e
		}
		if receipt.CommandID != commandID || receipt.PreviewID != args.PreviewID || receipt.State != step.State || receipt.NextEffectOrdinal != step.Cursor || receipt.ManifestCount != post.Witness.Count || receipt.ManifestDigest != post.Witness.Digest || receipt.PolicyEpoch != step.Epoch {
			return zero, soloCompensationRecovery()
		}
		ctx, e = transaction.arm(owner.expiresAt)
		if e != nil {
			return zero, e
		}
		return s.soloWithdrawalApplyFinish(requestContext, transaction, owner, request.Digest, receipt, publish)
	}
	plan, err := s.soloWithdrawalApplyPlan(ctx, tx, owner, args.PreviewID)
	if err != nil {
		return zero, err
	}
	original := owner
	original.expiresAt = soloWithdrawalMinimum(owner.expiresAt, plan.Deadline)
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
		return ctx.Err()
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
	var own, global int
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(c.principal=?),0),count(*) FROM solo_commands c JOIN solo_command_steps z ON z.command_id=c.command_id WHERE z.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id) AND z.state NOT IN('complete','failed')`, owner.principal).Scan(&own, &global); err != nil {
		return zero, err
	}
	if own >= 1000 || global >= 10000 {
		return zero, domain.Fail("budget_exceeded", "unfinished Solo command limit reached")
	}
	post, err := soloWithdrawalInitialPost(args.PreviewID, plan)
	if err != nil {
		return zero, err
	}
	postPayload, err := newSoloPayload(s.identity, owner.principal, selector.CurrentProject, owner.epoch, now, post)
	if err != nil {
		return zero, err
	}
	var grantID, grantRevision any
	if owner.kind == "client" {
		grantID, grantRevision = owner.grant.ID, owner.grant.Revision
	}
	metadata := map[string]any{"command_id": commandID, "core_id": s.identity, "principal": owner.principal, "binding_kind": owner.kind, "binding_id": owner.binding, "project_scope": selector.CurrentProject, "operation": "withdraw.apply", "request_digest": request.Digest, "request_payload_id": request.ID, "preview_id": args.PreviewID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": owner.epoch, "admitted_at": now}
	for _, v := range []any{request, postPayload, metadata} {
		if err = admit(v); err != nil {
			return zero, err
		}
	}
	for _, payload := range []soloPayload{request, postPayload} {
		if err = insertSoloPayload(ctx, tx, payload); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_commands(command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,preview_id,grant_id,grant_revision,policy_epoch,admitted_at) VALUES(?,?,?,?,?,?,'withdraw.apply',?,?,?,?,?,?,?)`, commandID, s.identity, owner.principal, owner.kind, owner.binding, selector.CurrentProject, request.Digest, request.ID, args.PreviewID, grantID, grantRevision, owner.epoch, now); err != nil {
		return zero, err
	}
	receipt := SoloWithdrawalCommandReceipt{CommandID: commandID, PreviewID: args.PreviewID, State: "accepted", NextEffectOrdinal: 1, ManifestCount: len(plan.Effects), ManifestDigest: plan.Witness.Digest, PolicyEpoch: owner.epoch}
	previous, err := s.soloWithdrawalAdmitStep(ctx, tx, owner, receipt, 1, "", postPayload.ID, now, admit)
	if err != nil {
		return zero, err
	}
	initial := map[string]any{"command_id": commandID, "initial_step": 1}
	if err = admit(initial); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_command_initial_steps VALUES(?,1)`, commandID); err != nil {
		return zero, err
	}
	type barrier struct {
		target   string
		revision int64
	}
	barriers := map[barrier]bool{}
	for _, effect := range plan.Effects {
		if effect.Disposition == "apply" {
			barriers[barrier{effect.TargetRefID, effect.TargetRevision}] = true
			for _, src := range effect.Sources {
				if src.Role == "support" {
					barriers[barrier{src.TargetRefID, src.Revision}] = true
				}
			}
		}
	}
	ordered := make([]barrier, 0, len(barriers))
	for v := range barriers {
		ordered = append(ordered, v)
	}
	slices.SortFunc(ordered, func(a, b barrier) int {
		if a.target < b.target {
			return -1
		}
		if a.target > b.target {
			return 1
		}
		if a.revision < b.revision {
			return -1
		}
		if a.revision > b.revision {
			return 1
		}
		return 0
	})
	for _, v := range ordered {
		row := map[string]any{"command_id": commandID, "target_ref_id": v.target, "revision": v.revision, "reason_payload_id": postPayload.ID}
		if err = admit(row); err != nil {
			return zero, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_support_barriers(command_id,target_ref_id,revision,reason_payload_id) VALUES(?,?,?,?)`, commandID, v.target, v.revision, postPayload.ID); err != nil {
			return zero, err
		}
	}
	receipt.State = "barrier_committed"
	if _, err = s.soloWithdrawalAdmitStep(ctx, tx, owner, receipt, 2, previous, postPayload.ID, now, admit); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	fresh, err := s.soloWithdrawalApplyPlan(ctx, tx, original, args.PreviewID)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(fresh.Witness, plan.Witness) {
		return zero, domain.Fail("conflict", "withdrawal changed before commit")
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return s.soloWithdrawalApplyFinish(requestContext, transaction, original, request.Digest, receipt, publish)
}

func (s *Store) soloWithdrawalAdmitStep(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, receipt SoloWithdrawalCommandReceipt, number int64, previous, postID string, at int64, admit func(any) error) (string, error) {
	result, err := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, at, receipt)
	if err != nil {
		return "", err
	}
	var predecessor any
	if previous != "" {
		predecessor = previous
	}
	row := map[string]any{"command_id": receipt.CommandID, "step": number, "previous_digest": predecessor, "state": receipt.State, "next_effect_ordinal": receipt.NextEffectOrdinal, "policy_epoch": owner.epoch, "postcondition_payload_id": postID, "result_payload_id": result.ID, "occurred_at": at}
	raw, _ := json.Marshal(row)
	digest := soloDigest(raw)
	row["step_digest"] = digest
	for _, v := range []any{result, row} {
		if err = admit(v); err != nil {
			return "", err
		}
	}
	if err = insertSoloPayload(ctx, tx, result); err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_command_steps VALUES(?,?,?,?,?,?,?,?,?,?)`, receipt.CommandID, number, predecessor, digest, receipt.State, receipt.NextEffectOrdinal, owner.epoch, postID, result.ID, at)
	return digest, err
}

func (s *Store) soloWithdrawalApplyFinish(ctx context.Context, transaction *leaseTransaction, owner soloIntakeAdmission, digest string, result SoloWithdrawalCommandReceipt, publish func(context.Context, SoloWithdrawalCommandReceipt) error) (SoloWithdrawalCommandReceipt, error) {
	var zero SoloWithdrawalCommandReceipt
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
	step, err := s.soloWithdrawalCommandProof(ctx, read, fresh, result.CommandID, digest)
	if err != nil {
		return zero, err
	}
	post, err := s.soloWithdrawalCommandPostProof(ctx, read, fresh, result.CommandID, step, &fresh.expiresAt)
	if err != nil {
		return zero, err
	}
	var retained SoloWithdrawalCommandReceipt
	proofOwner := fresh
	proofOwner.epoch = step.Epoch
	if err = s.soloWithdrawalDecode(ctx, read, proofOwner, step.ResultID, &retained); err != nil {
		return zero, err
	}
	if retained != result || post.PreviewID != result.PreviewID || post.Witness.Count != result.ManifestCount || post.Witness.Digest != result.ManifestDigest {
		return zero, soloCompensationRecovery()
	}
	deadline := soloWithdrawalMinimum(owner.expiresAt, fresh.expiresAt)
	work, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err = work.Err(); err != nil {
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
	if err = work.Err(); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	if err = read.Commit(); err != nil {
		return zero, err
	}
	if err = work.Err(); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	return result, nil
}
