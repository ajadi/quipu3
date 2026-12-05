package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
)

// This deliberately supports only small indexes whose complete physical shadow
// records equal a fresh canonical generation. A different valid segment layout
// is unavailable, not corruption. The proof itself performs no source merge,
// rebuild or write: integrity.start gives an intact index that layout first
// (solo_integrity_fts_layout.go).
type soloIntegrityContentFTS struct {
	Core, Schema, AtomSources, AtomCopies, Digest string
	Epoch, Atoms, Records                         int64
}

type soloIntegrityFTSCursor struct {
	guard, atoms                *soloIntegrityAtomSourceCursor
	copies                      *soloIntegrityAtomCopyCursor
	sources                     soloIntegrityAtomSources
	copySources                 soloIntegrityAtomCopies
	cap                         *soloSanitationCapability
	scratch                     *soloFTSScratch
	last                        int64
	first                       bool
	phase, cell                 int
	record, offset, rows, heads int64
	done                        bool
}

// soloFTSScratch is the private in-memory canonical build (spec P8b). It is
// shared by a cursor and its unit checkpoints, so a restore never resurrects
// a finished handle: build commit and close are explicit states, an error on
// the scratch connection is terminal, and close happens exactly once.
type soloFTSScratch struct {
	db        *sql.DB
	reference *sql.Conn
	build     *sql.Tx
	committed bool
	closed    bool
	closes    int
	err       error
}

// fail records a terminal scratch error; no retained state is used after it.
func (s *soloFTSScratch) fail(err error) error {
	if s.err == nil {
		s.err = soloIntegrityScratchError(err)
	}
	return s.err
}

func (s *soloFTSScratch) close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	s.closes++
	if s.build != nil && !s.committed {
		_ = s.build.Rollback()
	}
	s.build = nil
	var err error
	if s.reference != nil {
		err = s.reference.Close()
		s.reference = nil
	}
	if s.db != nil {
		if e := s.db.Close(); err == nil {
			err = e
		}
		s.db = nil
	}
	return err
}

// open reports whether the build transaction is still the open, uncommitted
// transaction this cursor began: neither autocommit nor rolled back.
func (s *soloFTSScratch) open() error {
	if s.err != nil {
		return s.err
	}
	if s.closed || s.committed || s.build == nil || s.reference == nil {
		return domain.Fail("conflict", "FTS scratch build is not open")
	}
	var autocommit bool
	if err := s.reference.Raw(func(raw any) error {
		conn, ok := raw.(interface{ AutoCommit() bool })
		if !ok {
			return domain.Fail("not_available", "FTS scratch driver is unsupported")
		}
		autocommit = conn.AutoCommit()
		return nil
	}); err != nil {
		return s.fail(err)
	}
	if autocommit {
		return s.fail(domain.Fail("conflict", "FTS scratch build transaction ended"))
	}
	return nil
}

// The small-index budget of the proof, shared with the layout preparation.
const (
	soloFTSMaxAtoms   = 4096
	soloFTSMaxBytes   = 1 << 20
	soloFTSMaxHead    = 65536
	soloFTSMaxRecords = 4096
)

var soloFTSIndexes = [...]string{"atom_fts", "legacy_atom_fts"}

// Names and ordering are trusted constants, never source-provided SQL.
var soloFTSShadows = []struct {
	suffix, columns, order string
	names                  []string
}{
	{"config", "k,v", "k", []string{"k", "v"}},
	{"data", "id,block", "id", []string{"id", "block"}},
	{"docsize", "id,sz", "id", []string{"id", "sz"}},
	{"idx", "segid,term,pgno", "segid,term", []string{"segid", "term", "pgno"}},
}

func (s *Store) beginSoloIntegrityContentFTS(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor) (c *soloIntegrityFTSCursor, err error) {
	if s == nil || atoms == nil || copies == nil || atoms.store != s || !soloIntegrityCatalogSameSource(atoms, copies.guard) {
		return nil, domain.Fail("not_available", "FTS requires matching completed atom and copy cursors")
	}
	if atoms.lease == nil || atoms.lease.sanitationCutoff == nil {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, sanitationUnavailable()))
	}
	cap := atoms.lease.sanitationCutoff.cap
	if cap == nil || cap.store != s || !cap.matches(atoms.owner) || cap.owner.kind != "local" || cap.owner.id == "" {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, sanitationUnavailable()))
	}
	work := ctx
	a, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	b, err := copies.Finalize(work)
	if err != nil {
		return nil, err
	}
	g := *atoms
	g.digest = sha256.New()
	c = &soloIntegrityFTSCursor{guard: &g, atoms: atoms, copies: copies, sources: a, copySources: b, cap: cap, first: true, scratch: &soloFTSScratch{}}
	defer func() {
		if err != nil {
			// The cursor is discarded, whatever the error: its scratch closes
			// now, and a lapsed unit begins a new one.
			_ = c.Close()
			_ = g.reject(soloIntegrityWorkError(ctx, err))
			c = nil
		}
	}()
	if err = c.fence(work); err != nil {
		return nil, err
	}
	var total, count, largest int64
	// Scalar admission happens before protected text or shadow records are read.
	err = g.lease.tx.QueryRowContext(work, `SELECT count(*),coalesce(sum(length(CAST(content_folded AS BLOB))),0),coalesce(max(length(CAST(content_folded AS BLOB))),0) FROM atoms`).Scan(&count, &total, &largest)
	if err != nil {
		return nil, err
	}
	if count > soloFTSMaxAtoms || total > soloFTSMaxBytes || largest > soloFTSMaxHead {
		return nil, domain.Fail("backpressure", "FTS canonical corpus exceeds small-index budget")
	}
	var records int64
	for _, prefix := range soloFTSIndexes {
		for _, table := range soloFTSShadows {
			var n int64
			if err = g.lease.tx.QueryRowContext(work, "SELECT count(*) FROM "+prefix+"_"+table.suffix).Scan(&n); err != nil {
				return nil, err
			}
			records += n
		}
	}
	if records > soloFTSMaxRecords {
		return nil, domain.Fail("backpressure", "FTS shadow record inventory exceeds small-index budget")
	}
	if err = g.encode([]any{"solo-content-fts/canonical-physical-v1", a, b, count, total, records}); err != nil {
		return nil, err
	}
	c.scratch.db, err = sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	c.scratch.db.SetMaxOpenConns(1)
	caller := soloIntegrityCallerContext(work)
	c.scratch.reference, err = c.scratch.db.Conn(caller)
	if err != nil {
		return nil, err
	}
	// The scratch has no disk path, no source connection, and an 8MiB SQLite page
	// ceiling. Cache is 1MiB; input strings are at most 64KiB. It grants no reads.
	_, err = c.scratch.reference.ExecContext(caller, `PRAGMA page_size=4096; PRAGMA max_page_count=2048; PRAGMA cache_size=-1024; PRAGMA temp_store=MEMORY;
	 CREATE TABLE atoms(content_folded TEXT,authorization_model TEXT);
	 CREATE VIRTUAL TABLE atom_fts USING fts5(content_folded,content='atoms',content_rowid='rowid');
	 INSERT INTO atom_fts(atom_fts) VALUES('rebuild');
	 CREATE VIEW legacy_fts_content AS SELECT rowid,content_folded FROM atoms WHERE authorization_model='legacy';
	 CREATE VIRTUAL TABLE legacy_atom_fts USING fts5(content_folded,content='legacy_fts_content',content_rowid='rowid');
	 INSERT INTO legacy_atom_fts(legacy_atom_fts) VALUES('rebuild');`)
	if err != nil {
		return nil, err
	}
	// The scratch build outlives each unit transaction and holds nothing of
	// the Store. It is one transaction for the whole build: a per-head
	// savepoint would flush FTS5 pending terms into extra segments. Its own
	// context ends only with the cursor; each statement runs under the
	// caller's context, never the unit's decision deadline.
	c.scratch.build, err = c.scratch.reference.BeginTx(context.WithoutCancel(caller), nil)
	return c, err
}

// Close is the cursor's terminal cleanup: it closes the scratch exactly once.
// It never marks the proof done.
func (c *soloIntegrityFTSCursor) Close() error {
	if c == nil {
		return nil
	}
	return c.scratch.close()
}

func (c *soloIntegrityFTSCursor) hooks() *soloIntegrityOperationHooks {
	if c.guard != nil && c.guard.lease != nil && c.guard.lease.operation != nil && c.guard.lease.operation.hooks != nil {
		return c.guard.lease.operation.hooks
	}
	return &soloIntegrityOperationHooks{}
}

func (c *soloIntegrityFTSCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityFTSCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.atoms == nil || c.copies == nil || !soloIntegrityCatalogSameSource(c.guard, c.atoms) || !soloIntegrityCatalogSameSource(c.guard, c.copies.guard) {
		return domain.Fail("not_available", "FTS source binding differs")
	}
	if c.cap == nil || c.cap.store != c.guard.store || c.guard.lease == nil || c.guard.lease.sanitationCutoff == nil || c.guard.lease.sanitationCutoff.cap != c.cap || !c.cap.matches(c.guard.owner) {
		return sanitationUnavailable()
	}
	if !c.done && (c.scratch == nil || c.scratch.closed) {
		return domain.Fail("not_available", "FTS scratch is closed")
	}
	if !c.done && c.scratch.err != nil {
		return c.scratch.err
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	a, err := c.atoms.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	b, err := c.copies.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if a != c.sources || b != c.copySources {
		return domain.Fail("conflict", "FTS prerequisites changed")
	}
	return nil

}

// Each call hydrates one head (<=64KiB) or one opaque pair of chunks (<=64KiB
// combined). OFFSET scans are bounded by the admitted 4096 shadow records.
func (c *soloIntegrityFTSCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "FTS cursor is missing")
	}
	// A failure is recorded on the guard and never closes the scratch here:
	// the operation's terminal path closes it once. A lapse leaves the
	// scratch as the checkpoint saw it plus at most the one head in flight.
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
			done = false
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.done {
		return true, nil
	}
	if c.phase == 0 {
		return false, c.head(work)
	}
	if c.phase == 9 {
		// Done only after the final fence passes; the scratch is no longer
		// needed and closes with the cursor.
		if err = c.fence(work); err != nil {
			return false, err
		}
		c.done = true
		return true, nil
	}
	return false, c.shadow(work)
}

// retained checks the private build before a head reuses or extends it: the
// transaction is still open, and its rows are exactly the checkpoint's heads
// plus at most the one head in flight (row).
func (c *soloIntegrityFTSCursor) retained(ctx context.Context, row int64) error {
	s := c.scratch
	if err := s.open(); err != nil {
		return err
	}
	var count int64
	var last sql.NullInt64
	if err := s.build.QueryRowContext(soloIntegrityCallerContext(ctx), `SELECT count(*),max(rowid) FROM atoms`).Scan(&count, &last); err != nil {
		return s.fail(err)
	}
	restored := count == c.heads && (c.first && !last.Valid || !c.first && last.Valid && last.Int64 == c.last)
	inFlight := row > 0 && count == c.heads+1 && last.Valid && last.Int64 == row
	if !restored && !inFlight {
		return domain.Fail("conflict", "FTS scratch head incomplete or changed")
	}
	return nil
}

func (c *soloIntegrityFTSCursor) head(ctx context.Context) error {
	g := c.guard
	caller := soloIntegrityCallerContext(ctx)
	var row, revision, size, metadata int64
	var id, event string
	err := g.lease.tx.QueryRowContext(ctx, `SELECT a.rowid,a.revision,length(CAST(a.content_folded AS BLOB)),length(CAST(a.id AS BLOB))+length(CAST(e.id AS BLOB)) FROM atoms a JOIN events e ON e.atom_id=a.id AND e.atom_revision=a.revision AND e.scope_key=a.scope_key WHERE (? OR a.rowid>?) ORDER BY a.rowid LIMIT 1`, c.first, c.last).Scan(&row, &revision, &size, &metadata)
	if err == sql.ErrNoRows {
		if c.heads != c.sources.Atoms {
			return domain.Fail("not_available", "FTS canonical head coverage differs")
		}
		s := c.scratch
		// Commit is explicit and kept by a redo: it writes only heads every
		// admitted unit re-proved. The integrity checks always run again.
		if !s.committed {
			if err = c.retained(ctx, 0); err != nil {
				return err
			}
			if err = s.build.Commit(); err != nil {
				return s.fail(err)
			}
			s.committed = true
		}
		if s.err != nil || s.closed {
			return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "FTS scratch is closed"))
		}
		// Only the independent scratch executes writer-style integrity commands.
		for _, name := range []string{"atom_fts", "legacy_atom_fts"} {
			if _, err = s.reference.ExecContext(caller, "INSERT INTO "+name+"("+name+",rank) VALUES('integrity-check',1)"); err != nil {
				return s.fail(err)
			}
		}
		c.phase = 1
		return nil
	}
	if err != nil {
		return err
	}
	if size < 0 || size > 65536 || metadata < 0 || metadata+size > 65536-1024 {
		return domain.Fail("backpressure", "FTS head exceeds hydration budget")
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT a.id,e.id FROM atoms a JOIN events e ON e.atom_id=a.id AND e.atom_revision=a.revision AND e.scope_key=a.scope_key WHERE a.rowid=? AND a.revision=?`, row, revision).Scan(&id, &event); err != nil {
		return err
	}
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, g.store, g.lease.tx))
	var sealBytes int64
	if err = g.lease.tx.QueryRowContext(proof, `SELECT length(CAST(authority_metadata AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(authority_digest AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, id, revision).Scan(&sealBytes); err != nil {
		return err
	}
	if sealBytes < 0 || metadata+sealBytes+size > 65536-1024 {
		return domain.Fail("backpressure", "FTS head and authority exceed hydration budget")
	}
	a, err := g.store.soloHistoricalAuthority(proof, g.lease.tx, "event", event, id, revision)
	if err != nil {
		return err
	}
	expiry, err := g.store.soloHistoricalReadAuthority(proof, g.lease.tx, g.owner, a, "get", "history")
	if err != nil {
		return err
	}
	if err = g.lease.narrowExpiry(expiry); err != nil {
		return err
	}
	var redacted bool
	if err = g.lease.tx.QueryRowContext(proof, `SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions WHERE copy_kind='atom' AND copy_id=? AND copy_revision=?)`, id, revision).Scan(&redacted); err != nil {
		return err
	}
	if redacted {
		return domain.Fail("not_available", "FTS redacted head requires separate retained proof")
	}
	if err = c.fence(proof); err != nil {
		return err
	}
	var content, model string
	if err = g.lease.tx.QueryRowContext(proof, `SELECT content_folded,authorization_model FROM atoms WHERE rowid=? AND id=? AND revision=?`, row, id, revision).Scan(&content, &model); err != nil {
		return err
	}
	if len(content) != int(size) || model != "scope-policy-v1" {
		return domain.Fail("not_available", "FTS head identity differs")
	}
	// The head was re-read and re-authorized above under this unit's fresh
	// decisions. Only now may a pair retained by a lapsed attempt count: it is
	// used only when complete and byte-equal. Probes read the ordinary and
	// docsize tables only and never flush FTS5 pending terms.
	if err = c.retained(ctx, row); err != nil {
		return err
	}
	s := c.scratch
	var built sql.NullString
	var model2 sql.NullString
	var indexed bool
	if err = s.build.QueryRowContext(caller, `SELECT (SELECT content_folded FROM atoms WHERE rowid=?1),(SELECT authorization_model FROM atoms WHERE rowid=?1),EXISTS(SELECT 1 FROM atom_fts_docsize WHERE id=?1)`, row).Scan(&built, &model2, &indexed); err != nil {
		return s.fail(err)
	}
	switch {
	case !built.Valid && !indexed:
		if _, err = s.build.ExecContext(caller, `INSERT INTO atoms(rowid,content_folded,authorization_model) VALUES(?,?,?)`, row, content, model); err != nil {
			return s.fail(err)
		}
		if c.hooks().betweenPair != nil {
			if err = c.hooks().betweenPair(caller); err != nil {
				return err
			}
		}
		if _, err = s.build.ExecContext(caller, `INSERT INTO atom_fts(rowid,content_folded) VALUES(?,?)`, row, content); err != nil {
			return s.fail(err)
		}
	case built.Valid && indexed && built.String == content && model2.String == model:
		// The complete pair of a lapsed attempt; inserting again would change
		// the layout.
	default:
		return domain.Fail("conflict", "FTS scratch head incomplete or changed")
	}
	// Legacy authority is unsupported by the parent cursor. Its index must match
	// the genuine empty canonical reference, including initial config/data rows.
	sum := sha256.Sum256([]byte(content))
	if err = g.encode([]any{"head", row, id, revision, event, size, hex.EncodeToString(sum[:])}); err != nil {
		return err
	}
	c.last, c.first = row, false
	c.heads++
	return c.fence(ctx)
}

func (c *soloIntegrityFTSCursor) shadow(ctx context.Context) error {
	caller := soloIntegrityCallerContext(ctx)
	n := c.phase - 1
	prefix := "atom_fts"
	if n >= 4 {
		prefix = "legacy_atom_fts"
		n -= 4
	}
	t := soloFTSShadows[n]
	table := prefix + "_" + t.suffix
	column := t.names[c.cell]
	query := fmt.Sprintf("SELECT typeof(%s),length(CAST(%s AS BLOB)) FROM %s ORDER BY %s LIMIT 1 OFFSET ?", column, column, table, t.order)
	var actualType, expectedType string
	var actualSize, expectedSize int64
	a := c.guard.lease.tx.QueryRowContext(ctx, query, c.record).Scan(&actualType, &actualSize)
	b := c.scratch.reference.QueryRowContext(caller, query, c.record).Scan(&expectedType, &expectedSize)
	if a == sql.ErrNoRows && b == sql.ErrNoRows {
		c.phase++
		c.record, c.offset, c.cell = 0, 0, 0
		return nil
	}
	if a != nil && a != sql.ErrNoRows {
		return a
	}
	if b != nil && b != sql.ErrNoRows {
		return c.scratch.fail(b)
	}
	if a != nil || b != nil || actualType != expectedType || actualSize != expectedSize || actualSize < 0 || actualSize > 8<<20 {
		return domain.Fail("not_available", "original FTS physical layout is unsupported")
	}
	query = fmt.Sprintf("SELECT substr(CAST(%s AS BLOB),?,32768) FROM %s ORDER BY %s LIMIT 1 OFFSET ?", column, table, t.order)
	var actual, expected []byte
	if err := c.guard.lease.tx.QueryRowContext(ctx, query, c.offset+1, c.record).Scan(&actual); err != nil {
		return err
	}
	if err := c.scratch.reference.QueryRowContext(caller, query, c.offset+1, c.record).Scan(&expected); err != nil {
		return c.scratch.fail(err)
	}
	if len(actual) > 32768 || len(expected) > 32768 || !bytes.Equal(actual, expected) {
		return domain.Fail("not_available", "original FTS physical layout is unsupported")
	}
	sum := sha256.Sum256(actual)
	if err := c.guard.encode([]any{table, c.record, column, actualType, actualSize, c.offset, hex.EncodeToString(sum[:])}); err != nil {
		return err
	}
	c.offset += int64(len(actual))
	if c.offset >= actualSize {
		c.offset = 0
		c.cell++
		if c.cell == len(t.names) {
			c.cell = 0
			c.record++
			c.rows++
		}
	}
	return c.fence(ctx)
}

func (c *soloIntegrityFTSCursor) Finalize(ctx context.Context) (r soloIntegrityContentFTS, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityFTSCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (r soloIntegrityContentFTS, err error) {
	if c == nil || c.guard == nil {
		return r, domain.Fail("not_available", "FTS cursor is missing")
	}
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
			r = soloIntegrityContentFTS{}
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return r, err
	}
	if !c.done {
		return r, domain.Fail("not_available", "FTS physical proof is incomplete")
	}
	// The completed proof no longer needs its scratch.
	if err = c.scratch.close(); err != nil {
		return r, err
	}
	g := c.guard
	return soloIntegrityContentFTS{Core: g.core, Schema: g.schema.Digest, AtomSources: c.sources.Digest, AtomCopies: c.copySources.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Atoms: c.heads, Records: c.rows}, nil
}
