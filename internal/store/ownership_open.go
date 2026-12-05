package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

type ownerProbe struct {
	identity string
	wal      bool
	journal  bool
}

func openWithOwnerLeases(ctx context.Context, path string, create bool, root, principal, expectedID, projectID string, beforeMigration func(string) error) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	// Lock the physical file before opening SQLite for writes. The lease also
	// covers a second name for a pre-006 database whose identity exists only
	// in the first name's WAL. Bootstrap protects creation of a missing file.
	if _, err = os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, domain.Fail("not_initialized", "database is not initialized; run init")
		}
		bootstrap, err := waitBootstrapLock(ctx, root)
		if err != nil {
			return nil, err
		}
		defer bootstrap.Close()
		if _, err = os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if _, err = probeOwnerFile(ctx, path, true); err != nil {
				return nil, err
			}
			if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return nil, err
			}
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				return nil, err
			}
			if err = f.Close(); err != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	id, err := ownerFileID(path)
	if err != nil {
		return nil, err
	}
	physical, err := tryOpenLease(filepath.Join(root, "file-"+id+".lock"))
	if err != nil {
		return nil, err
	}
	if physical != nil {
		defer func() {
			if physical != nil {
				_ = physical.Close()
			}
		}()
	}
	p, err := probeOwnerFile(ctx, path, create)
	if err != nil {
		return nil, err
	}
	// Only an admitted file at this exact SQLite namespace can authorize
	// attachment while its physical lease is held. A hard-link alias can have
	// different WAL/journal state and therefore gets no attachment identity.
	if physical == nil {
		if p.identity != "" && !p.journal {
			if expectedID != "" && p.identity != expectedID {
				return nil, domain.Invalid("server project and Core identity do not match")
			}
			active, err := sourceLeaseHeld(root, path, p.identity, id)
			if err != nil {
				return nil, err
			}
			if active {
				return nil, &ownedElsewhereError{identity: p.identity}
			}
		}
		return nil, ErrOwnerFileBusy
	}
	// With a hot journal or a first identity that exists only in WAL the
	// committed identity must be selected from a detached recovery view.
	detached := p.journal || (p.identity == "" && p.wal)
	if detached {
		if err = withOwnerRecovery(ctx, path, root, func(uri string) error {
			var e error
			p.identity, e = probeOwnerBinding(ctx, uri, true, projectID)
			return e
		}); err != nil {
			return nil, err
		}
	}
	if expectedID != "" && p.identity != expectedID {
		return nil, domain.Invalid("server project and Core identity do not match")
	}
	needMainIdentity := p.identity == "" || detached
	if p.identity == "" {
		if p.identity, err = newCoreIdentity(); err != nil {
			return nil, err
		}
	}
	lock, err := acquireOwnerLock(root, p.identity, principal)
	if err != nil {
		// A WAL-bearing copy cannot authorize attachment to another file
		// based on the immutable main image alone. Fail closed without opening it.
		if _, held := OwnedElsewhere(err); held && p.wal && !detached {
			return nil, domain.Fail("not_available", "uncheckpointed copy of an owned Core")
		}
		return nil, err
	}
	lock.physical = physical
	physical = nil // ownership transfers to the Store or its error cleanup
	if (p.wal || projectID != "") && !detached && beforeMigration == nil {
		// The persistent, immutable Core ID is leased. Check its committed
		// WAL view and quarantine before a write-capable connection or upgrade.
		uri := sqliteReadOnlyURI(path)
		if !p.wal {
			uri += "&immutable=1"
		}
		actual, e := probeOwnerBinding(ctx, uri, true, projectID)
		if e == nil && actual != p.identity {
			e = domain.Fail("not_available", "store identity changed during ownership acquisition")
		}
		if e != nil {
			return nil, errors.Join(e, lock.Close())
		}
	}
	if beforeMigration != nil {
		// The legacy bootstrap must prove the committed contents while both
		// leases are held, before even a supported upgrade may modify them.
		check := func(uri string) error {
			actual, e := probeOwnerBinding(ctx, uri, true, projectID)
			if e != nil {
				return e
			}
			if actual != p.identity {
				return domain.Fail("not_available", "store identity changed during ownership acquisition")
			}
			return beforeMigration(uri)
		}
		if p.wal || p.journal {
			err = withOwnerRecovery(ctx, path, root, check)
		} else {
			err = check(sqliteReadOnlyURI(path) + "&immutable=1")
		}
		if err != nil {
			return nil, errors.Join(err, lock.Close())
		}
	}
	currentFile, err := ownerFileID(path)
	if err != nil || currentFile != id {
		return nil, errors.Join(domain.Fail("not_available", "store file changed during ownership acquisition"), err, lock.Close())
	}
	s, err := openStoreWithIdentity(ctx, path, create, p.identity)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	s.owner = lock
	if s.identity != p.identity {
		return nil, errors.Join(domain.Fail("not_available", "store identity changed during ownership acquisition"), s.Close())
	}
	// Publish an attachable witness only when other processes can read its
	// immutable ID without consulting or mutating the active WAL.
	if needMainIdentity {
		mainID, readErr := probeOwnerSQLite(ctx, sqliteReadOnlyURI(path)+"&immutable=1", false)
		if readErr != nil || mainID != s.identity {
			var busy, frames, checkpointed int
			err = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(FULL)").Scan(&busy, &frames, &checkpointed)
			if err == nil && (busy != 0 || checkpointed != frames) {
				err = domain.Fail("not_available", "initial Core identity could not be checkpointed")
			}
			if err != nil {
				return nil, errors.Join(err, s.Close())
			}
		}
	}
	currentFile, err = ownerFileID(path)
	if err != nil || currentFile != id {
		return nil, errors.Join(domain.Fail("not_available", "store file changed during ownership acquisition"), err, s.Close())
	}
	key := sourceLeasePath(root, path, s.identity, id)
	lock.source, err = tryOpenLease(key)
	if err == nil && lock.source == nil {
		err = domain.Fail("not_available", "store file is already open")
	}
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func probeOwnerFile(ctx context.Context, path string, create bool) (p ownerProbe, err error) {
	wal, err := ownerFileStatus(path + "-wal")
	if err != nil {
		return p, err
	}
	journal, err := ownerFileStatus(path + "-journal")
	if err != nil {
		return p, err
	}
	p.wal, p.journal = wal != nil && wal.Size() > 0, journal != nil && journal.Size() > 0
	main, err := ownerFileStatus(path)
	if err != nil {
		return p, err
	}
	if main == nil {
		if p.wal || p.journal {
			return p, domain.Fail("not_available", "store recovery files have no database")
		}
		if !create {
			return p, domain.Fail("not_initialized", "database is not initialized; run init")
		}
		return p, nil
	}
	if main.Size() == 0 || p.journal {
		return p, nil
	}
	p.identity, err = probeOwnerSQLite(ctx, sqliteReadOnlyURI(path)+"&immutable=1", !p.wal)
	if err != nil && p.wal && ctx.Err() == nil {
		// The main file can predate its first committed schema pages.
		return p, nil
	}
	return p, err
}

func probeOwnerSQLite(ctx context.Context, uri string, checkQuarantine bool) (identity string, err error) {
	return probeOwnerBinding(ctx, uri, checkQuarantine, "")
}

// ErrProjectNotRegistered lets existing CLI callers preserve the discovery
// error contract when the earlier read-only ownership gate catches this case.
var ErrProjectNotRegistered = domain.Invalid("server project is not registered on its Core")

func probeOwnerBinding(ctx context.Context, uri string, checkQuarantine bool, projectID string) (identity string, err error) {
	db, err := sql.Open("sqlite3", uri)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var app, version int
	if err = tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return "", err
	}
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return "", err
	}
	if version < 0 || version > SchemaVersion || (app != 0 && app != ApplicationID) || (app == 0) != (version == 0) {
		return "", domain.Fail("incompatible_schema", "database is not a supported Quipu3 store")
	}
	if checkQuarantine {
		if err = erasureRestoreAvailable(ctx, tx); err != nil {
			return "", err
		}
	}
	if version < canonicalIdentityMigrationVersion {
		return "", nil
	}
	if projectID != "" {
		var registered bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM project_registry WHERE project_id=?)", projectID).Scan(&registered); err != nil {
			return "", err
		}
		if !registered {
			return "", ErrProjectNotRegistered
		}
	}
	return readCoreIdentity(ctx, tx)
}

func ownerFileStatus(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil && !info.Mode().IsRegular() {
		return nil, domain.Fail("not_available", "store is not a regular file")
	}
	return info, err
}

func sourceLeasePath(root, path, identity, id string) string {
	key := sha256.Sum256([]byte(path + "\x00" + id + "\x00" + identity))
	return filepath.Join(root, fmt.Sprintf("source-%x.lock", key))
}

func sourceLeaseHeld(root, path, identity, id string) (bool, error) {
	key := sourceLeasePath(root, path, identity, id)
	f, err := os.Open(key)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Inspectors take only a shared lock: two simultaneous inspectors can
	// never mistake each other's probes for an admitted, exclusive witness.
	shared, err := trySharedLockFile(f)
	if err != nil || !shared {
		return err == nil, errors.Join(err, f.Close())
	}
	return false, errors.Join(unlockFile(f), f.Close())
}

func waitBootstrapLock(ctx context.Context, root string) (*ownerLock, error) {
	path := filepath.Join(root, "bootstrap.lock")
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := tryOpenLease(path)
		if err != nil || lock != nil {
			return lock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// A nil lock without error means another process holds the OS lease.
func tryOpenLease(path string) (*ownerLock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	held, err := tryLockFile(f)
	if err != nil || !held {
		return nil, errors.Join(err, f.Close())
	}
	return &ownerLock{file: f}, nil
}
