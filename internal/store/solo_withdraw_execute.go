package store

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Execute one bounded slice from the authenticated server cursor. The caller
// owns the armed transaction, physical commit and post-commit publication fence.
// Every inverse and its progress step share that transaction, including failures.
func (s *Store) soloWithdrawalExecuteBatch(ctx context.Context, transaction *leaseTransaction, owner soloIntakeAdmission, commandID, digest string, admission scopepolicy.Admission) (SoloWithdrawalCommandReceipt, soloIntakeAdmission, error) {
	var zero SoloWithdrawalCommandReceipt
	if transaction == nil || transaction.store != s || transaction.tx == nil || admission == nil || domain.ValidateSoloID(commandID) != nil {
		return zero, owner, domain.Invalid("trusted leased withdrawal execution required")
	}
	if err := transaction.check(); err != nil {
		return zero, owner, err
	}
	// Bound this slice independently of a longer authorization lease. Narrow
	// the physical commit fence as well as the SQL/admission work context.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := transaction.narrowExpiry(deadline); err != nil {
		return zero, owner, err
	}
	tx := transaction.tx
	original := owner
	fence := func() error {
		fresh, _, _, expiry, err := s.correctAuthority(ctx, tx, owner, &original, owner.epoch)
		if err != nil {
			return err
		}
		owner = fresh
		return transaction.narrowExpiry(expiry)
	}
	if err := fence(); err != nil {
		return zero, owner, err
	}
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, transaction.narrowExpiry)
	step, err := s.soloWithdrawalCommandProof(ctx, tx, owner, commandID, digest)
	if err != nil {
		return zero, owner, err
	}
	expiry := transaction.expires
	post, err := s.soloWithdrawalCommandPostProof(ctx, tx, owner, commandID, step, &expiry)
	if err != nil {
		return zero, owner, err
	}
	if err = transaction.narrowExpiry(expiry); err != nil {
		return zero, owner, err
	}
	preview, plan, err := s.soloWithdrawalRetainedPlan(ctx, tx, owner, commandID, &expiry)
	if err != nil {
		return zero, owner, err
	}
	proofOwner := owner
	proofOwner.epoch = step.Epoch
	var receipt SoloWithdrawalCommandReceipt
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, step.ResultID, &receipt); err != nil {
		return zero, owner, err
	}
	if receipt.CommandID != commandID || receipt.PreviewID != preview || receipt.State != step.State || receipt.NextEffectOrdinal != step.Cursor || receipt.PolicyEpoch != step.Epoch || receipt.ManifestCount != len(plan.Effects) || receipt.ManifestDigest != plan.Witness.Digest {
		return zero, owner, soloCompensationRecovery()
	}
	if step.State == "complete" {
		if err = transaction.narrowExpiry(expiry); err == nil {
			err = fence()
		}
		return receipt, owner, err
	}
	if step.State != "barrier_committed" && step.State != "running" {
		return zero, owner, domain.Fail("conflict", "withdrawal command requires recovery disposition")
	}
	admit := func(value any) error {
		if err := fence(); err != nil {
			return err
		}
		if err := admitAuthorization(ctx, admission, value); err != nil {
			return err
		}
		return fence()
	}
	// Preserve entries also advance the cursor; cap scanned entries so a batch
	// cannot exceed either the frozen effect limit or the immutable step bound.
	end := min(step.Cursor+16, int64(len(plan.Effects))+1)
	for {
		if step.Cursor < end {
			effect := plan.Effects[step.Cursor-1]
			if effect.Disposition == "apply" {
				id, e := newIntakeID()
				if e != nil {
					return zero, owner, e
				}
				request := soloCompensationApplyRequest{CommandID: commandID, EffectID: id, EffectOrdinal: step.Cursor, Effect: effect, Heads: post.Heads, Admission: admission}
				var result soloCompensationApplyResult
				if effect.Target.Kind == "state" {
					result, err = s.applySoloStateCompensation(ctx, tx, owner, request)
				} else {
					result, err = s.applySoloCompensation(ctx, tx, owner, request)
				}
				if err != nil {
					return zero, owner, err
				}
				owner.epoch += result.EpochDelta
				for _, changed := range result.Heads {
					found := false
					for i, head := range post.Heads {
						if head.TargetRefID == changed.TargetRefID {
							if head.Target != changed.Target || changed.Revision != head.Revision+1 {
								return zero, owner, soloCompensationRecovery()
							}
							post.Heads[i] = changed
							found = true
							break
						}
					}
					if !found {
						return zero, owner, soloCompensationRecovery()
					}
				}
				if err = fence(); err != nil {
					return zero, owner, err
				}
				ctx = withSoloStateReadAuthority(ctx, s, tx, owner, transaction.narrowExpiry)
			}
			step.Cursor++
		}
		receipt.NextEffectOrdinal = step.Cursor
		receipt.PolicyEpoch = owner.epoch
		receipt.State = "running"
		if step.Cursor == int64(len(plan.Effects))+1 {
			receipt.State = "complete"
		}
		at := max(time.Now().UnixMicro(), step.At)
		payload, e := newSoloPayload(s.identity, owner.principal, owner.selector.CurrentProject, owner.epoch, at, post)
		if e != nil {
			return zero, owner, e
		}
		if err = admit(payload); err != nil {
			return zero, owner, err
		}
		if err = insertSoloPayload(ctx, tx, payload); err != nil {
			return zero, owner, err
		}
		number := step.Number + 1
		previous, e := s.soloWithdrawalAdmitStep(ctx, tx, owner, receipt, number, step.Digest, payload.ID, at, admit)
		if e != nil {
			return zero, owner, e
		}
		step = soloWithdrawalCommandStep{Number: number, Cursor: step.Cursor, Epoch: owner.epoch, At: at, Digest: previous, State: receipt.State, PostID: payload.ID}
		if step.Cursor == end {
			break
		}
	}
	// Re-read the immutable chain and canonical heads before the caller commits.
	step, err = s.soloWithdrawalCommandProof(ctx, tx, owner, commandID, digest)
	if err == nil {
		_, err = s.soloWithdrawalCommandPostProof(ctx, tx, owner, commandID, step, &expiry)
	}
	if err == nil {
		err = transaction.narrowExpiry(expiry)
	}
	if err == nil {
		err = fence()
	}
	if err != nil {
		return zero, owner, err
	}
	return receipt, owner, nil
}
