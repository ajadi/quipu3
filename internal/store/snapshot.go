package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
)

// Snapshot writes a consistent independent SQLite copy. VACUUM INTO includes committed
// WAL content; the copy is then validated before it is reported to the caller.
func (s *Store) Snapshot(ctx context.Context, destination string) (string, error) {
	if s.owner == nil {
		return "", domain.Fail("not_available", "snapshot requires direct local Core ownership")
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return "", err
	}
	if filepath.Clean(abs) == filepath.Clean(s.path) {
		return "", domain.Invalid("snapshot destination must differ from the source store")
	}
	if _, err = os.Lstat(abs); err == nil {
		return "", domain.Fail("storage_error", "snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err = os.Stat(filepath.Dir(abs)); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(filepath.Dir(abs), ".quipu-snapshot-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	if err = secureSnapshotDirectory(stage); err != nil {
		return "", domain.Fail("storage_error", "snapshot staging cannot be secured")
	}
	staged := filepath.Join(stage, "snapshot.db")
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "VACUUM INTO ?", staged); err != nil {
		return "", domain.Fail("storage_error", "snapshot failed")
	}
	if err = secureSnapshotFile(staged); err != nil {
		return "", domain.Fail("storage_error", "snapshot cannot be secured")
	}
	if err = validateSnapshot(ctx, staged, s.identity); err != nil {
		return "", err
	}
	if err = publishSnapshotNoReplace(staged, abs); err != nil {
		return "", err
	}
	return abs, nil
}

// publishSnapshotNoReplace makes the prepared snapshot visible without ever
// replacing a file which appeared after Snapshot's initial destination check.
// The staging directory is a sibling of destination, so a hard link is an
// atomic no-replace publication on the same filesystem. The caller's deferred
// staging-directory removal drops the temporary link after this returns.
func publishSnapshotNoReplace(staged, destination string) error {
	if err := os.Link(staged, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return domain.Fail("storage_error", "snapshot destination already exists")
		}
		return domain.Fail("storage_error", "snapshot publication failed")
	}
	return nil
}

func validateSnapshot(ctx context.Context, path, identity string) error {
	check, err := sql.Open("sqlite3", sqliteReadOnlyURI(path))
	if err != nil {
		return err
	}
	defer check.Close()
	var integrity, copiedID string
	if err = check.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil || integrity != "ok" {
		return domain.Fail("storage_error", "snapshot failed validation")
	}
	if err = check.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&copiedID); err != nil || copiedID != identity {
		return domain.Fail("storage_error", "snapshot identity validation failed")
	}
	return nil
}
