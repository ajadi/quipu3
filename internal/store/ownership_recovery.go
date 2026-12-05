package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
)

// Recover an uncertain image only inside the owner's private scratch directory.
// Keep the same input limit as detached recovery and never copy or trust SHM.
func withOwnerRecovery(ctx context.Context, path, root string, inspect func(uri string) error) (err error) {
	const limit = erasureRestoreMaxBytes
	suffixes := [...]string{"", "-wal", "-journal"}
	var before [len(suffixes)]os.FileInfo
	var total int64
	for n, suffix := range suffixes {
		info, err := ownerFileStatus(path + suffix)
		if err != nil {
			return err
		}
		before[n] = info
		if info != nil {
			if info.Size() > limit-total {
				return domain.Fail("not_available", "uncheckpointed ownership probe exceeds the recovery limit")
			}
			total += info.Size()
		}
	}
	if before[0] == nil {
		return domain.Fail("not_available", "store changed during ownership acquisition")
	}
	dir, err := os.MkdirTemp(root, ".opening-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if err = secureSnapshotDirectory(dir); err != nil {
		return err
	}
	image := filepath.Join(dir, "probe.db")
	for n, suffix := range suffixes {
		if before[n] == nil {
			continue
		}
		out, err := os.OpenFile(image+suffix, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err = secureSnapshotFile(image + suffix); err != nil {
			return errors.Join(err, out.Close())
		}
		_, copyErr := erasureRestoreCopy(ctx, path+suffix, out)
		if err = errors.Join(copyErr, out.Close()); err != nil {
			return err
		}
	}
	for n, suffix := range suffixes {
		info, err := ownerFileStatus(path + suffix)
		if err != nil {
			return err
		}
		prior := before[n]
		if (prior == nil) != (info == nil) || (info != nil && (!os.SameFile(prior, info) || prior.Size() != info.Size() || !prior.ModTime().Equal(info.ModTime()))) {
			return domain.Fail("not_available", "store changed during ownership acquisition")
		}
	}
	// A hot journal may require rollback. SQLite may change only this image.
	return inspect(sqliteFileURI(image, map[string][]string{"mode": {"rw"}}))
}
