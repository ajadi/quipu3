//go:build !linux || !amd64

package store

import "context"

func openCutoverTargetFiles(context.Context, cutoverJournalSpec, cutoverJournalManifest, string, *cutoverTargetState, func(string) error) (cutoverTargetFiles, error) {
	return nil, errCutoverFenceUnsupported
}
