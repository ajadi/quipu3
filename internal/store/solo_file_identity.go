package store

import (
	"context"
	"errors"
	"os"

	"github.com/ajadi/quipu3/internal/domain"
)

// VerifiedLocalFileID returns the physical identity used by the local owner
// lease. It checks the ordinary file and its owner boundary without opening
// SQLite. A checkpoint updates the same file. A replacement file has a new ID.
func VerifiedLocalFileID(path string) (string, error) {
	if err := verifyLocalOwnerFiles(path); err != nil {
		return "", err
	}
	return ownerFileID(path)
}

// VerifySoloProject checks the committed Core, project and restore gate in
// one read-only transaction. A live WAL must participate: a checkpointed
// registration alone cannot witness a later quarantine or project removal.
func VerifySoloProject(ctx context.Context, path, core, project string) error {
	before, err := VerifiedLocalFileID(path)
	if err != nil {
		return err
	}
	sizes := make(map[string]int64, 3)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		i, e := os.Lstat(path + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !i.Mode().IsRegular() {
			return domain.Invalid("invalid store sidecar")
		}
		sizes[suffix] = i.Size()
	}
	probe := func(uri string) error {
		got, e := probeOwnerBinding(ctx, uri, true, project)
		if e != nil {
			return e
		}
		if got != core {
			return domain.Invalid("selected Core identity differs")
		}
		return nil
	}
	_, wal := sizes["-wal"]
	_, shm := sizes["-shm"]
	switch {
	case sizes["-journal"] > 0 || (sizes["-wal"] > 0 && !shm):
		// A hot rollback or a WAL lacking its shared index may require writes.
		// Recover only a private bounded copy, never the selected source.
		root, e := LocalOwnerRoot()
		if e != nil {
			return e
		}
		err = withOwnerRecovery(ctx, path, root, probe)
	case wal && shm:
		err = probe(sqliteReadOnlyURI(path))
	default:
		err = probe(sqliteReadOnlyURI(path) + "&immutable=1")
	}
	if err != nil {
		return err
	}
	after, err := VerifiedLocalFileID(path)
	if err != nil {
		return err
	}
	if before != after {
		return domain.Invalid("store changed during registration check")
	}
	return nil
}
