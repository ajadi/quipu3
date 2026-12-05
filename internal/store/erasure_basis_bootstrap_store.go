package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Separate, configured storage. This is original-cut retention, not a writer
// enrollment certificate. Its private handle must never be decoded from source
// seq1, caller JSON, a supplied digest, or an authority callback.
type erasureBasisBootstrapStore struct{ db *sql.DB }
type erasureBasisRetainedBootstrapCut struct {
	store   *erasureBasisBootstrapStore
	summary erasureBasisBootstrapSummary
}

var erasureBasisBootstrapDDL = []string{
	`CREATE TABLE cut_header(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1),core_id TEXT NOT NULL,schema_version INTEGER NOT NULL,rule_version INTEGER NOT NULL,source_epoch INTEGER NOT NULL,sequence INTEGER NOT NULL CHECK(sequence=1),digest TEXT NOT NULL,facts INTEGER NOT NULL,relations INTEGER NOT NULL,metadata_bytes INTEGER NOT NULL,chunks INTEGER NOT NULL,families INTEGER NOT NULL) STRICT`,
	`CREATE TABLE cut_families(ordinal INTEGER PRIMARY KEY,family TEXT NOT NULL UNIQUE,facts INTEGER NOT NULL CHECK(facts>=0)) STRICT`,
	`CREATE TABLE cut_facts(ordinal INTEGER PRIMARY KEY,family TEXT NOT NULL,native_key TEXT NOT NULL,native_revision INTEGER NOT NULL,metadata_hash TEXT NOT NULL,byte_count INTEGER NOT NULL,relation_count INTEGER NOT NULL,UNIQUE(family,native_key)) STRICT`,
	`CREATE TABLE cut_relations(ordinal INTEGER NOT NULL,relation INTEGER NOT NULL,predicate TEXT NOT NULL,target_family TEXT NOT NULL,target_native_key TEXT NOT NULL,target_revision INTEGER NOT NULL,PRIMARY KEY(ordinal,relation),FOREIGN KEY(ordinal) REFERENCES cut_facts(ordinal)) STRICT, WITHOUT ROWID`,
	`CREATE TABLE cut_chunks(ordinal INTEGER NOT NULL,chunk INTEGER NOT NULL,bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 4096),PRIMARY KEY(ordinal,chunk),FOREIGN KEY(ordinal) REFERENCES cut_facts(ordinal)) STRICT, WITHOUT ROWID`,
}

func erasureBasisBootstrapDefinitions() []string {
	defs := slices.Clone(erasureBasisBootstrapDDL)
	for _, table := range []string{"cut_header", "cut_families", "cut_facts", "cut_relations", "cut_chunks"} {
		for _, op := range []string{"UPDATE", "DELETE"} {
			defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_no_%s BEFORE %s ON %s BEGIN SELECT RAISE(ABORT,'immutable bootstrap cut'); END`, table, op, op, table))
		}
		// Header is inserted last. All append/OR REPLACE paths then fail even
		// with recursive_triggers OFF; reads also require exact cardinalities.
		defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_no_append BEFORE INSERT ON %s WHEN EXISTS(SELECT 1 FROM cut_header) BEGIN SELECT RAISE(ABORT,'sealed bootstrap cut'); END`, table, table))
	}
	return defs
}

// The path comes from trusted owner configuration, never from a source receipt.
// Authorization precedes even file creation. Caller must configure a separate
// protected directory; this constructor does not manufacture that trust.
func openErasureBasisBootstrapStore(ctx context.Context, path string, create bool, admit scopepolicy.Admission) (*erasureBasisBootstrapStore, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || admit == nil {
		return nil, errErasureBasisBootstrap
	}
	request, err := json.Marshal(struct{ Operation, Path string }{"retain_bootstrap_cut", filepath.Clean(path)})
	if err != nil {
		return nil, err
	}
	if err = admit(ctx, request); err != nil {
		return nil, err
	}
	mode := "rw"
	if create {
		mode = "rwc"
	}
	db, err := sql.Open("sqlite3", sqliteFileURI(path, url.Values{"mode": {mode}, "_foreign_keys": {"on"}, "_busy_timeout": {"50"}, "_synchronous": {"EXTRA"}, "_txlock": {"immediate"}}))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 && create {
		for _, ddl := range erasureBasisBootstrapDefinitions() {
			if _, err = tx.ExecContext(ctx, ddl); err != nil {
				return nil, err
			}
		}
	}
	if err = validateErasureBasisBootstrapStore(ctx, tx); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	ok = true
	return &erasureBasisBootstrapStore{db: db}, nil
}

func validateErasureBasisBootstrapStore(ctx context.Context, tx *sql.Tx) error {
	if ctx == nil || tx == nil {
		return errErasureBasisBootstrap
	}
	defs := erasureBasisBootstrapDefinitions()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		return err
	}
	if n != len(defs) {
		return errErasureBasisBootstrap
	}
	for _, ddl := range defs {
		var found int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE sql=?`, ddl).Scan(&found); err != nil {
			return err
		}
		if found != 1 {
			return errErasureBasisBootstrap
		}
	}
	return nil
}

// retainPinned enumerates raw native identities, including all empty namespaces.
// The source owner must prohibit same-TX mutations throughout both passes. An
// independent journal transaction is committed before the comparison starts.
func (s *erasureBasisBootstrapStore) retainPinned(ctx context.Context, native *sql.Tx, admit scopepolicy.Admission) (*erasureBasisRetainedBootstrapCut, error) {
	if ctx == nil || s == nil || s.db == nil || admit == nil {
		return nil, errErasureBasisBootstrap
	}
	c, err := newErasureBasisBootstrapCandidate(ctx, native)
	if err != nil {
		return nil, err
	}
	// Count first, so actual costs are admitted before retained durable writes.
	for !c.done {
		if _, _, err = c.step(ctx); err != nil {
			return nil, err
		}
	}
	summary, err := c.finish(ctx)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return nil, err
	}
	if err = admit(ctx, encoded); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = validateErasureBasisBootstrapStore(ctx, tx); err != nil {
		return nil, err
	}
	for _, table := range []string{"cut_header", "cut_families", "cut_facts", "cut_relations", "cut_chunks"} {
		var n int64
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			return nil, err
		}
		if n != 0 {
			return nil, errErasureBasisBootstrap
		}
	}
	c, err = newErasureBasisBootstrapCandidate(ctx, native)
	if err != nil {
		return nil, err
	}
	var inFamily int64
	for !c.done {
		family, ordinal := c.families[c.family], c.family+1
		f, found, e := c.step(ctx)
		if e != nil {
			return nil, e
		}
		if !found {
			if _, err = tx.ExecContext(ctx, `INSERT INTO cut_families VALUES(?,?,?)`, ordinal, family, inFamily); err != nil {
				return nil, err
			}
			inFamily = 0
			continue
		}
		inFamily++
		if err = insertErasureBasisBootstrapFact(ctx, tx, c.cost.Facts, f); err != nil {
			return nil, err
		}
	}
	second, err := c.finish(ctx)
	if err != nil {
		return nil, err
	}
	if second != summary {
		return nil, errErasureBasisBootstrap
	}
	h := summary.Header
	b := summary.Cost
	if _, err = tx.ExecContext(ctx, `INSERT INTO cut_header VALUES(1,1,?,?,?,?,?,?,?,?,?,?,?)`, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Sequence, summary.Digest, b.Facts, b.Relations, b.MetadataBytes, b.Chunks, summary.Families); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	cut := &erasureBasisRetainedBootstrapCut{store: s, summary: summary}
	if err = cut.comparePinned(ctx, native); err != nil {
		return nil, err
	}
	return cut, nil
}

func insertErasureBasisBootstrapFact(ctx context.Context, tx *sql.Tx, ordinal int64, f erasureBasisSourceFact) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO cut_facts VALUES(?,?,?,?,?,?,?)`, ordinal, f.Family, f.NativeKey, f.NativeRevision, f.MetadataHash, len(f.Metadata), len(f.Relations)); err != nil {
		return err
	}
	for offset := 0; offset < len(f.Metadata); offset += 4096 {
		end := min(offset+4096, len(f.Metadata))
		if _, err := tx.ExecContext(ctx, `INSERT INTO cut_chunks VALUES(?,?,?)`, ordinal, offset/4096+1, f.Metadata[offset:end]); err != nil {
			return err
		}
	}
	relations := slices.Clone(f.Relations)
	slices.SortFunc(relations, compareErasureBasisRelations)
	for i, r := range relations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cut_relations VALUES(?,?,?,?,?,?)`, ordinal, i+1, r.Predicate, r.TargetFamily, r.TargetNativeKey, r.TargetRevision); err != nil {
			return err
		}
	}
	return nil
}

// All comparisons use trusted native-captured scalar/4096-byte parameters. No
// untrusted journal metadata/body/JSON is hydrated before equality succeeds.
func (c *erasureBasisRetainedBootstrapCut) comparePinned(ctx context.Context, native *sql.Tx) error {
	if ctx == nil || c == nil || c.store == nil || c.store.db == nil {
		return errErasureBasisBootstrap
	}
	tx, err := c.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = validateErasureBasisBootstrapStore(ctx, tx); err != nil {
		return err
	}
	if err = c.checkHeader(ctx, tx); err != nil {
		return err
	}
	walk, err := newErasureBasisBootstrapCandidate(ctx, native)
	if err != nil {
		return err
	}
	var inFamily int64
	for !walk.done {
		family, ordinal := walk.families[walk.family], walk.family+1
		f, found, e := walk.step(ctx)
		if e != nil {
			return e
		}
		if !found {
			if err = bootstrapExact(ctx, tx, `SELECT count(*) FROM cut_families WHERE ordinal=? AND family=? AND facts=?`, ordinal, family, inFamily); err != nil {
				return err
			}
			inFamily = 0
			continue
		}
		inFamily++
		n := walk.cost.Facts
		if err = bootstrapExact(ctx, tx, `SELECT count(*) FROM cut_facts WHERE ordinal=? AND family=? AND native_key=? AND native_revision=? AND metadata_hash=? AND byte_count=? AND relation_count=?`, n, f.Family, f.NativeKey, f.NativeRevision, f.MetadataHash, len(f.Metadata), len(f.Relations)); err != nil {
			return err
		}
		for offset := 0; offset < len(f.Metadata); offset += 4096 {
			if err = bootstrapExact(ctx, tx, `SELECT count(*) FROM cut_chunks WHERE ordinal=? AND chunk=? AND bytes=?`, n, offset/4096+1, f.Metadata[offset:min(offset+4096, len(f.Metadata))]); err != nil {
				return err
			}
		}
		relations := slices.Clone(f.Relations)
		slices.SortFunc(relations, compareErasureBasisRelations)
		for i, r := range relations {
			if err = bootstrapExact(ctx, tx, `SELECT count(*) FROM cut_relations WHERE ordinal=? AND relation=? AND predicate=? AND target_family=? AND target_native_key=? AND target_revision=?`, n, i+1, r.Predicate, r.TargetFamily, r.TargetNativeKey, r.TargetRevision); err != nil {
				return err
			}
		}
	}
	summary, err := walk.finish(ctx)
	if err != nil {
		return err
	}
	if summary != c.summary {
		return errErasureBasisBootstrap
	}
	for _, v := range []struct {
		table string
		n     int64
	}{{"cut_header", 1}, {"cut_families", int64(summary.Families)}, {"cut_facts", summary.Cost.Facts}, {"cut_relations", summary.Cost.Relations}, {"cut_chunks", summary.Cost.Chunks}} {
		var n int64
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM `+v.table).Scan(&n); err != nil {
			return err
		}
		if n != v.n {
			return errErasureBasisBootstrap
		}
	}
	return nil
}

func bootstrapExact(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	var n int64
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return errErasureBasisBootstrap
	}
	return nil
}
func (c *erasureBasisRetainedBootstrapCut) checkHeader(ctx context.Context, tx *sql.Tx) error {
	h, b := c.summary.Header, c.summary.Cost
	return bootstrapExact(ctx, tx, `SELECT count(*) FROM cut_header WHERE singleton=1 AND version=1 AND core_id=? AND schema_version=? AND rule_version=? AND source_epoch=? AND sequence=? AND digest=? AND facts=? AND relations=? AND metadata_bytes=? AND chunks=? AND families=?`, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Sequence, c.summary.Digest, b.Facts, b.Relations, b.MetadataBytes, b.Chunks, c.summary.Families)
}
