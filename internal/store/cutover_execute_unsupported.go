//go:build !linux || !amd64

package store

import (
	"context"

	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A positive cutover requires the tested local Linux ext4 fence profile.
// Refuse before consulting a source, journal, target or configuration.
func ApplyCutover(context.Context, *CutoverReplayBundle, scopepolicy.Admission, map[int64]embed.Adapter) error {
	return errCutoverFenceUnsupported
}

func ResumeCutover(context.Context, *CutoverReplayBundle, scopepolicy.Admission, map[int64]embed.Adapter) error {
	return errCutoverFenceUnsupported
}

func RollbackCutover(context.Context, *CutoverReplayBundle, scopepolicy.Admission) error {
	return errCutoverFenceUnsupported
}
