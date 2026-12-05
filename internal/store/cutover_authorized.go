package store

import (
	"context"
	"sync/atomic"
)

// withAuthorizedCutoverOperation keeps current administrator authority around
// the entire synchronous journal operation, including its durable writes and
// target callback. verifyState must establish the actual identities/readiness
// for the specific action; manifest equality alone never establishes readiness.
// In particular, Finish requires complete target and configuration verification.
// Opening a journal belongs inside a begin operation; a reopened journal must
// use a new operation and the same frozen manifest, never an old receipt.
// Trusted use must pass actionCtx (or a cancellation-preserving child) into the
// journal and keep all work synchronous. WithoutCancel and custom contexts that
// detach cancellation are forbidden: context values/deadlines cannot prove that
// an arbitrary context implementation preserves its parent's cancellation.
func withAuthorizedCutoverOperation(ctx context.Context, source cutoverAuthoritySource, manifest cutoverJournalManifest, action cutoverJournalAction, verifyState cutoverJournalAuthorization, use func(context.Context, cutoverJournalAuthorization) error) error {
	if ctx == nil || verifyState == nil || use == nil {
		return errCutoverAuthority
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Validate bounded collections and scalar lengths before copying anything.
	if _, err := cutoverManifestAuthorityRequest(action, manifest); err != nil {
		return err
	}
	frozen := cloneCutoverJournalManifest(manifest)
	request, err := cutoverManifestAuthorityRequest(action, frozen)
	if err != nil {
		return err
	}
	return withCutoverAuthority(ctx, source, request, func(authorityCtx context.Context, _ cutoverAuthorityReceipt) error {
		// This per-operation marker rejects unrelated contexts; the deadline
		// check also rejects an undelimited context. These are misuse checks,
		// not proof against a trusted callback deliberately detaching cancellation.
		marker := new(struct{ scope byte })
		actionCtx, cancel := context.WithCancel(context.WithValue(authorityCtx, marker, marker))
		defer cancel()
		var active, called, admitted, violated atomic.Bool
		active.Store(true)
		defer active.Store(false)
		authorize := func(journalCtx context.Context, actual cutoverJournalAction, state cutoverJournalView) error {
			if !active.Load() || !called.CompareAndSwap(false, true) {
				violated.Store(true)
				return errCutoverAuthority
			}
			if err := actionCtx.Err(); err != nil {
				return err
			}
			if journalCtx == nil || journalCtx.Value(marker) != marker {
				return errCutoverAuthority
			}
			if err := journalCtx.Err(); err != nil {
				return err
			}
			deadline, ok := journalCtx.Deadline()
			authorityDeadline, _ := actionCtx.Deadline()
			if !ok || deadline.After(authorityDeadline) || journalCtx.Done() == nil {
				return errCutoverAuthority
			}
			if actual != action || state.Manifest == nil {
				return errCutoverAuthority
			}
			current, err := cutoverManifestAuthorityRequest(actual, *state.Manifest)
			if err != nil || current != request {
				return errCutoverAuthority
			}
			if err := verifyState(journalCtx, actual, cloneCutoverJournalView(state)); err != nil {
				return err
			}
			if err := actionCtx.Err(); err != nil {
				return err
			}
			if err := journalCtx.Err(); err != nil {
				return err
			}
			if !active.Load() || violated.Load() {
				return errCutoverAuthority
			}
			admitted.Store(true)
			return nil
		}
		if err := use(actionCtx, authorize); err != nil {
			return err
		}
		if err := actionCtx.Err(); err != nil {
			return err
		}
		if !admitted.Load() || violated.Load() {
			return errCutoverAuthority
		}
		return nil
	})
}
