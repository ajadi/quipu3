//go:build !linux || !amd64

package store

import "context"

func openCutoverConfigPublisher(context.Context, cutoverConfigPlan, cutoverJournalSpec, cutoverJournalView, func(string, int) error) (cutoverConfigPublisher, error) {
	return nil, errCutoverFenceUnsupported
}
