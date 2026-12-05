package store

import (
	"context"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverSoloRebuildApply publishes the bounded FTS repair receipt. The receipt
// is durable before delivery; delivery remains inside fresh canonical reproof.
func (s *Store) DeliverSoloRebuildApply(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloApplyArguments, current func(context.Context, string) error, admission scopepolicy.Admission, publish func(context.Context, domain.SoloRebuildApplyReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	if admission == nil || publish == nil || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.PreviewID) != nil {
		return domain.Fail("not_available", "repair apply requires an admitted preview")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	g, owner, _, err := s.soloIntegrityDeliveryAdmission(ctx, principal, binding, selector, "", current)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	ctx, originalCancel := context.WithDeadline(ctx, g.expires)
	defer originalCancel()
	// Admission releases its reservation. Acquire exactly one reservation for
	// staging, commit and the subsequent fresh writer; do not nest read locks.
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = soloOwnerControlBounds(ctx, g.tx); err != nil {
		return err
	}
	verified := owner
	if err = verified.prepare(ctx, s, g.tx); err != nil {
		return err
	}
	if verified.id != owner.id || verified.principal != owner.principal || verified.kind != owner.kind || verified.binding != owner.binding || verified.selector.CurrentProject != owner.selector.CurrentProject || verified.epoch != owner.epoch {
		return domain.Fail("conflict", "repair apply owner authority changed")
	}
	if err = g.narrowExpiry(verified.expiresAt); err != nil {
		return err
	}
	if err = g.check(); err != nil {
		return err
	}
	owner = verified
	atoms, err := s.beginSoloIntegrityAtomSources(ctx, g, owner)
	if err != nil {
		return err
	}
	for n := 0; ; n++ {
		if n >= 1024 {
			return domain.Fail("backpressure", "repair apply source proof exceeds work budget")
		}
		done, e := atoms.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			break
		}
	}
	copies, err := s.beginSoloIntegrityAtomCopies(ctx, g, atoms.owner)
	if err != nil {
		return err
	}
	for n := 0; ; n++ {
		if n >= 1024 {
			return domain.Fail("backpressure", "repair apply copy proof exceeds work budget")
		}
		done, e := copies.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			break
		}
	}
	apply, err := s.beginSoloIntegrityFTSRepairApply(ctx, atoms, copies, soloIntegrityDeliveryCurrent(owner, current), admission, command, args.PreviewID)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, apply.Close()) }()
	for n := 0; n < 132; n++ {
		done, e := apply.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			_, err = apply.commitThen(ctx, func(work context.Context, receipt soloFTSRepairApplyReceipt) error {
				return publish(work, domain.SoloRebuildApplyReceipt{Version: receipt.Version, CommandID: receipt.CommandID, PreviewID: receipt.PreviewID, Generation: receipt.Generation, WitnessDigest: receipt.WitnessDigest, ExpiresAt: receipt.ExpiresAt, Subsystems: append([]string(nil), soloRepairSubsystems(receipt.Subsystems)...)})
			})
			return err
		}
	}
	return domain.Fail("backpressure", "repair apply staging exceeds work budget")
}
