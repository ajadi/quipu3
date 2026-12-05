//go:build !linux || !amd64

package store

import "context"

func openCutoverJournalStorage(context.Context, cutoverJournalSpec) (cutoverJournalStorage, error) {
	return nil, errCutoverFenceUnsupported
}

func validateCutoverJournalFence(cutoverFenceReceipt) error { return errCutoverFenceUnsupported }
