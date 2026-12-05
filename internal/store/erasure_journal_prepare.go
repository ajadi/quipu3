package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// PrepareSoloErasureJournal makes the independent erasure journal at path
// available to restore (TASK-144, 144d). Recording an erasure creates the
// journal lazily; a packaged server needs it before the first restore. A
// missing journal is created with only this Core's identity and the zero head,
// staged and published without replacing anything, and only for a store that
// has never recorded an erasure: for one that has, an empty journal would
// invent its history, so that is a named refusal. An existing journal must
// belong to this Core and trail the store by at most one receipt.
//
// Precondition: no erasure is recorded concurrently (solo-serve calls it
// before composing erasure). Even then the no-replace publish makes a racing
// creator fail rather than replace a journal.
func (s *Store) PrepareSoloErasureJournal(ctx context.Context, destination string) error {
	path, err := filepath.Abs(destination)
	if err != nil || strings.TrimSpace(destination) == "" || strings.EqualFold(filepath.Clean(path), filepath.Clean(s.path)) ||
		strings.EqualFold(filepath.Dir(path), s.path) || strings.HasPrefix(strings.ToLower(path), strings.ToLower(s.path)+"-") {
		return domain.Invalid("independent erasure journal destination is invalid")
	}
	info, statErr := os.Lstat(path)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			return erasureJournalUnavailable()
		}
		if main, err := os.Stat(s.path); err != nil || os.SameFile(main, info) {
			return erasureJournalUnavailable()
		}
		journal, err := sql.Open(leaseSQLiteDriverName, sqliteFileURI(path, url.Values{"mode": {"ro"}}))
		if err != nil {
			return err
		}
		defer journal.Close()
		head, err := erasureJournalReadHead(ctx, journal, s.identity)
		if err != nil {
			return err
		}
		// The journal may trail the store by the one receipt whose retention
		// a crash interrupted (recording retries it); never by more.
		var latest int64
		if err = s.db.QueryRowContext(ctx, `SELECT coalesce(max(sequence),0) FROM erasure_receipts`).Scan(&latest); err != nil {
			return err
		}
		if head.Sequence < latest-1 {
			return erasureJournalUnavailable()
		}
		return nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return erasureJournalUnavailable()
	}
	var erased bool
	if err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts)`).Scan(&erased); err != nil {
		return err
	}
	if erased {
		return domain.Fail("not_available", "the store has erasure history but its independent erasure journal is missing")
	}
	return createSoloErasureJournal(ctx, path, s.identity)
}

// CreateSoloErasureJournal creates, without replacing anything, the empty
// independent erasure journal of core at destination: identity and the zero
// head only. A snapshot restore uses it when the owner pins the erasure head
// at zero, the statement that the Core never recorded an erasure.
func CreateSoloErasureJournal(ctx context.Context, destination, core string) error {
	path, err := filepath.Abs(destination)
	if err != nil || strings.TrimSpace(destination) == "" || domain.ValidateID(core) != nil {
		return domain.Invalid("independent erasure journal destination is invalid")
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return erasureJournalUnavailable()
	}
	return createSoloErasureJournal(ctx, path, core)
}

// ReadSoloErasureJournalHead reads the recovery head of the journal at path
// for core, read-only. The head describes that journal; only the owner can
// state that it is the latest one.
func ReadSoloErasureJournalHead(ctx context.Context, path, core string) (ErasureJournalHead, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return ErasureJournalHead{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > erasureRestoreMaxBytes {
		return ErasureJournalHead{}, erasureJournalUnavailable()
	}
	journal, err := sql.Open(leaseSQLiteDriverName, sqliteFileURI(path, url.Values{"mode": {"ro"}}))
	if err != nil {
		return ErasureJournalHead{}, err
	}
	defer journal.Close()
	return erasureJournalReadRecoveryHead(ctx, journal, core)
}

func createSoloErasureJournal(ctx context.Context, path, identity string) error {
	stage, err := os.MkdirTemp(filepath.Dir(path), ".quipu-erasure-journal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = secureSnapshotDirectory(stage); err != nil {
		return err
	}
	staged := filepath.Join(stage, "journal.db")
	journal, err := sql.Open(leaseSQLiteDriverName, sqliteFileURI(staged, url.Values{"mode": {"rwc"}, "_foreign_keys": {"on"}, "_txlock": {"immediate"}, "_synchronous": {"EXTRA"}}))
	if err != nil {
		return err
	}
	journal.SetMaxOpenConns(1)
	err = func() error {
		tx, err := journal.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, strings.Join(erasureJournalDefinitions, ";\n")+";"); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_journal_identity VALUES(1,1,?,0,?)`, identity, erasureJournalZero); err != nil {
			return err
		}
		if _, err = erasureJournalReadHead(ctx, tx, identity); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err = errors.Join(err, journal.Close()); err != nil {
		return err
	}
	if err = secureSnapshotFile(staged); err != nil {
		return err
	}
	return publishErasureJournal(staged, path)
}
