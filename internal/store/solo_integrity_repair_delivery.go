package store

import (
	"context"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverSoloRebuildPreview publishes only the bounded FTS preview. The receipt
// is durable before delivery; delivery remains inside fresh canonical reproof.
func (s *Store) DeliverSoloRebuildPreview(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, args domain.SoloRebuildPreviewArguments, current func(context.Context, string) error, admission scopepolicy.Admission, publish func(context.Context, domain.SoloRebuildPreviewReceipt) error) (err error) {
	defer func() { err = soloStorageBackpressure(err) }()
	if admission == nil || publish == nil || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(args.JobID) != nil || !domain.SoloRebuildSubsystems(args.Subsystems) {
		return domain.Fail("not_available", "repair preview requires supported derived subsystems")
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
		return domain.Fail("conflict", "repair preview owner authority changed")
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
			return domain.Fail("backpressure", "repair preview source proof exceeds work budget")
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
			return domain.Fail("backpressure", "repair preview copy proof exceeds work budget")
		}
		done, e := copies.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			break
		}
	}
	preview, err := s.beginSoloIntegrityFTSRepairPreview(ctx, atoms, copies, soloIntegrityDeliveryCurrent(owner, current), admission, command, args)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, preview.Close()) }()
	for n := 0; n < 132; n++ {
		done, e := preview.Step(ctx)
		if e != nil {
			return e
		}
		if done {
			_, err = preview.commitThen(ctx, func(work context.Context, receipt soloFTSRepairPreviewReceipt) error {
				return publish(work, domain.SoloRebuildPreviewReceipt{Version: receipt.Version, CommandID: receipt.CommandID, PreviewID: receipt.PreviewID, JobID: args.JobID, WitnessDigest: receipt.WitnessDigest, ExpiresAt: receipt.ExpiresAt, Subsystems: append([]string(nil), args.Subsystems...)})
			})
			return err
		}
	}
	return domain.Fail("backpressure", "repair preview staging exceeds work budget")
}
