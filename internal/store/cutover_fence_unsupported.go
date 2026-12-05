//go:build !linux || !amd64

package store

import "context"

// No files, journal, target or configuration are touched on unsupported hosts.
func fenceCutoverSources(context.Context, []cutoverFenceSource, cutoverFenceJournal) (*cutoverFenceReceipt, error) {
	return nil, errCutoverFenceUnsupported
}

func verifyCutoverFence(context.Context, cutoverFenceReceipt) error {
	return errCutoverFenceUnsupported
}

func verifyCutoverFenceWithinSlot(context.Context, cutoverFenceReceipt) error {
	return errCutoverFenceUnsupported
}

func rollbackCutoverFence(context.Context, cutoverFenceReceipt, cutoverFenceRollbackAuthorization, cutoverFenceJournal) error {
	return errCutoverFenceUnsupported
}
