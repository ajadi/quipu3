//go:build !windows

package store

import (
	"errors"
	"os"
	"path/filepath"
)

// The journal's first durable acknowledgement includes its directory entry.
// SQLite EXTRA covers later rollback-journal commits, including unlink sync.
func publishErasureJournal(staged, destination string) error {
	if err := publishSnapshotNoReplace(staged, destination); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
