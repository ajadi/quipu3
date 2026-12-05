package store

import (
	"context"
	"crypto/sha256"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"time"
)

// This private repair covers small original scope-policy FTS corpora only.
// The trusted caller retains its authority reservation through Commit/Close.
// Progress is request-local: no durable repair job or public preview is issued.
type soloIntegrityFTSRepair struct {
	atoms         *soloIntegrityAtomSourceCursor
	copies        *soloIntegrityAtomCopyCursor
	staged        *soloIntegrityFTSCursor
	sources       soloIntegrityAtomSources
	copySources   soloIntegrityAtomCopies
	admission     soloIntegrityJobAdmission
	ready, closed bool
}

func (s *Store) beginSoloIntegrityFTSRepair(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission) (c *soloIntegrityFTSRepair, err error) {
	if s == nil || atoms == nil || copies == nil || atoms.store != s || !soloIntegrityCatalogSameSource(atoms, copies.guard) || atoms.lease == nil || atoms.lease.sanitationCutoff != nil || current == nil || admit == nil {
		return nil, domain.Fail("not_available", "FTS repair requires completed writer-bound originals")
	}
	c = &soloIntegrityFTSRepair{atoms: atoms, copies: copies, admission: soloIntegrityJobAdmission{Transaction: atoms.lease, Owner: atoms.owner, CurrentOwner: current, Admission: admit}}
	owned := c
	defer func() {
		if err != nil {
			_ = owned.Close()
			c = nil
		}
	}()
	work, cancel := soloRepairContext(ctx, atoms.lease.expires)
	defer cancel()
	if c.sources, err = atoms.Finalize(work); err != nil {
		return nil, err
	}
	if c.copySources, err = copies.Finalize(work); err != nil {
		return nil, err
	}
	if err = c.fence(work); err != nil {
		return nil, err
	}
	var count, total int64
	if err = atoms.lease.tx.QueryRowContext(work, `SELECT count(*),coalesce(sum(length(CAST(content_folded AS BLOB))),0) FROM atoms`).Scan(&count, &total); err != nil {
		return nil, err
	}
	if count > 64 || total > 65536 {
		return nil, domain.Fail("backpressure", "FTS repair corpus exceeds 64 heads/64KiB")
	}
	// Reuse the bounded canonical scratch resource holder,
	// not the FTS physical admission which intentionally requires a read cutoff.
	guard := *atoms
	guard.digest = sha256.New()
	c.staged = &soloIntegrityFTSCursor{guard: &guard, atoms: atoms, copies: copies, sources: c.sources, copySources: c.copySources, first: true, scratch: &soloFTSScratch{}}
	c.staged.scratch.db, err = sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	c.staged.scratch.db.SetMaxOpenConns(1)
	c.staged.scratch.reference, err = c.staged.scratch.db.Conn(work)
	if err != nil {
		return nil, err
	}
	_, err = c.staged.scratch.reference.ExecContext(work, `PRAGMA page_size=4096; PRAGMA max_page_count=2048; PRAGMA cache_size=-1024; PRAGMA temp_store=MEMORY;
 CREATE TABLE atoms(content_folded TEXT,authorization_model TEXT);
 CREATE VIRTUAL TABLE atom_fts USING fts5(content_folded,content='atoms',content_rowid='rowid');
 CREATE VIEW legacy_fts_content AS SELECT rowid,content_folded FROM atoms WHERE authorization_model='legacy';
 CREATE VIRTUAL TABLE legacy_atom_fts USING fts5(content_folded,content='legacy_fts_content',content_rowid='rowid');`)
	if err != nil {
		return nil, err
	}
	c.staged.scratch.build, err = c.staged.scratch.reference.BeginTx(atoms.lease.ctx, nil)
	return c, err
}

func (c *soloIntegrityFTSRepair) fence(ctx context.Context) error {
	if c == nil || c.closed || c.atoms == nil || c.copies == nil || !soloIntegrityCatalogSameSource(c.atoms, c.copies.guard) {
		return domain.Fail("not_available", "FTS repair is unavailable")
	}
	if err := soloIntegrityJobOwner(ctx, &c.admission); err != nil {
		return err
	}
	if err := soloOwnerControlBounds(ctx, c.atoms.lease.tx); err != nil {
		return err
	}
	original := c.admission.Owner
	fresh, _, _, expiry, err := c.atoms.store.correctAuthority(ctx, c.atoms.lease.tx, original, &original, original.epoch)
	if err != nil {
		return err
	}
	c.admission.Owner = fresh
	if err = c.atoms.lease.narrowExpiry(expiry); err != nil {
		return err
	}
	a, err := c.atoms.Finalize(ctx)
	if err != nil {
		return err
	}
	b, err := c.copies.Finalize(ctx)
	if err != nil {
		return err
	}
	if a != c.sources || b != c.copySources {
		return domain.Fail("conflict", "FTS repair originals changed")
	}
	return c.atoms.lease.check()
}

func (c *soloIntegrityFTSRepair) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	if c.staged != nil {
		_ = c.staged.Close()
	}
	return c.atoms.lease.close()
}

// Step stages one authorised canonical head. No source index is consulted or
// changed; interruption rolls the source writer back to its prior generation.
func (c *soloIntegrityFTSRepair) Step(ctx context.Context) (done bool, err error) {
	if c == nil {
		return false, domain.Fail("not_available", "FTS repair missing")
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	work, cancel := soloRepairContext(ctx, c.atoms.lease.expires)
	defer cancel()
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.ready {
		return true, nil
	}
	if err = c.head(work); err != nil {
		return false, err
	}
	return c.ready, c.fence(work)
}

func (c *soloIntegrityFTSRepair) head(ctx context.Context) error {
	f, g := c.staged, c.atoms
	var row, revision, size, metadata int64
	err := g.lease.tx.QueryRowContext(ctx, `SELECT a.rowid,a.revision,length(CAST(a.content_folded AS BLOB)),length(CAST(a.id AS BLOB))+length(CAST(e.id AS BLOB)) FROM atoms a JOIN events e ON e.atom_id=a.id AND e.atom_revision=a.revision AND e.scope_key=a.scope_key WHERE (? OR a.rowid>?) ORDER BY a.rowid LIMIT 1`, f.first, f.last).Scan(&row, &revision, &size, &metadata)
	if err == sql.ErrNoRows {
		if f.heads != c.sources.Atoms {
			return domain.Fail("not_available", "FTS repair head coverage differs")
		}
		if err = f.scratch.build.Commit(); err != nil {
			return err
		}
		f.scratch.build = nil
		for _, name := range []string{"atom_fts", "legacy_atom_fts"} {
			if _, err = f.scratch.reference.ExecContext(ctx, "INSERT INTO "+name+"("+name+",rank) VALUES('integrity-check',1)"); err != nil {
				return err
			}
		}
		c.ready = true
		return nil
	}
	if err != nil {
		return err
	}
	if size < 0 || metadata < 0 || size+metadata > 65536-1024 {
		return domain.Fail("backpressure", "FTS repair head exceeds budget")
	}
	var id, event string
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT a.id,e.id FROM atoms a JOIN events e ON e.atom_id=a.id AND e.atom_revision=a.revision AND e.scope_key=a.scope_key WHERE a.rowid=? AND a.revision=?`, row, revision).Scan(&id, &event); err != nil {
		return err
	}
	proof := withSoloAuthoritySnapshot(ctx, g.store, g.lease.tx)
	var sealBytes int64
	if err = g.lease.tx.QueryRowContext(proof, `SELECT length(CAST(authority_metadata AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(authority_digest AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, id, revision).Scan(&sealBytes); err != nil {
		return err
	}
	if sealBytes < 0 || sealBytes+metadata+size > 65536-1024 {
		return domain.Fail("backpressure", "FTS repair authority exceeds budget")
	}
	seal, err := g.store.soloHistoricalAuthority(proof, g.lease.tx, "event", event, id, revision)
	if err != nil {
		return err
	}
	expiry, err := g.store.soloHistoricalReadAuthority(proof, g.lease.tx, g.owner, seal, "get", "history")
	if err != nil {
		return err
	}
	if err = g.lease.narrowExpiry(expiry); err != nil {
		return err
	}
	var erased bool
	if err = g.lease.tx.QueryRowContext(proof, `SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions WHERE copy_kind='atom' AND copy_id=? AND copy_revision=?)`, id, revision).Scan(&erased); err != nil {
		return err
	}
	if erased {
		return domain.Fail("not_available", "FTS repair retained head unsupported")
	}
	if err = c.fence(proof); err != nil {
		return err
	}
	var body, model string
	if err = g.lease.tx.QueryRowContext(proof, `SELECT content_folded,authorization_model FROM atoms WHERE rowid=? AND id=? AND revision=?`, row, id, revision).Scan(&body, &model); err != nil {
		return err
	}
	if len(body) != int(size) || model != "scope-policy-v1" {
		return domain.Fail("not_available", "FTS repair canonical identity differs")
	}
	if _, err = f.scratch.build.ExecContext(ctx, `INSERT INTO atoms(rowid,content_folded,authorization_model) VALUES(?,?,?)`, row, body, model); err != nil {
		return err
	}
	if _, err = f.scratch.build.ExecContext(ctx, `INSERT INTO atom_fts(rowid,content_folded) VALUES(?,?)`, row, body); err != nil {
		return err
	}
	f.last, f.first = row, false
	f.heads++
	return nil
}

// Commit publishes both fixed native rebuilds in the original transaction.
// A failed second rebuild, policy decision or lease fence rolls both back.
func (c *soloIntegrityFTSRepair) Commit(ctx context.Context) (err error) {
	if c == nil {
		return domain.Fail("not_available", "FTS repair missing")
	}
	defer func() { _ = c.Close() }()
	work, cancel := soloRepairContext(ctx, c.atoms.lease.expires)
	defer cancel()
	if err = c.fence(work); err != nil {
		return err
	}
	if !c.ready {
		return domain.Fail("not_available", "FTS repair staging incomplete")
	}
	if err = admitAuthorization(work, c.admission.Admission, map[string]any{"operation": "rebuild.apply", "component": "fts", "core_id": c.sources.Core, "schema": c.sources.Schema, "atom_sources": c.sources.Digest, "atom_copies": c.copySources.Digest, "heads": c.sources.Atoms}); err != nil {
		return err
	}
	if err = c.fence(work); err != nil {
		return err
	}
	for _, name := range []string{"atom_fts", "legacy_atom_fts"} {
		if _, err = c.atoms.lease.tx.ExecContext(work, "INSERT INTO "+name+"("+name+") VALUES('rebuild')"); err != nil {
			return err
		}
		if _, err = c.atoms.lease.tx.ExecContext(work, "INSERT INTO "+name+"("+name+",rank) VALUES('integrity-check',1)"); err != nil {
			return err
		}
	}
	// Only fixed SQLite derived-index commands have run since the last complete
	// canonical fence. Do not relabel their total_changes as an original proof.
	if err = soloIntegrityJobOwner(work, &c.admission); err != nil {
		return err
	}
	if err = c.atoms.lease.check(); err != nil {
		return err
	}
	return c.atoms.lease.commit()
}

// soloRepairContext keeps the repair operations' own request bound; it is not
// on the integrity start/step/report path.
func soloRepairContext(ctx context.Context, expiry time.Time) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(10 * time.Second)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	return context.WithDeadline(ctx, deadline)
}
