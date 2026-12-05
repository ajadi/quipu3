package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisChain = errors.New("independent erasure basis chain unavailable")

// This protected, configured store retains shared transitions after a private
// verified bootstrap. It establishes no enrollment, native producer equation,
// original issuer, or journal acknowledgement capability.
type erasureBasisChainStore struct {
	db                     *sql.DB
	seed                   *erasureBasisRetainedBootstrapCut
	maxBytes, maxRelations int64
}

func erasureBasisChainDefinitions() []string {
	defs := []string{
		`CREATE TABLE chain_seed(singleton INTEGER PRIMARY KEY CHECK(singleton=1),summary BLOB NOT NULL CHECK(length(summary) BETWEEN 1 AND 16384)) STRICT`,
		`CREATE TABLE erasure_basis_commits(sequence INTEGER PRIMARY KEY CHECK(sequence>=2),core_id TEXT NOT NULL,schema_version INTEGER NOT NULL,rule_version INTEGER NOT NULL,source_epoch INTEGER NOT NULL,mode TEXT NOT NULL,previous_hash TEXT NOT NULL,fact_count INTEGER NOT NULL CHECK(fact_count>=0),relation_count INTEGER NOT NULL CHECK(relation_count>=0),commit_hash TEXT NOT NULL) STRICT`,
		`CREATE TABLE erasure_basis_facts(sequence INTEGER NOT NULL REFERENCES erasure_basis_commits(sequence) DEFERRABLE INITIALLY DEFERRED,ordinal INTEGER NOT NULL CHECK(ordinal>0),family TEXT NOT NULL,native_key TEXT NOT NULL,fact_version INTEGER NOT NULL,prior_sequence INTEGER,prior_ordinal INTEGER,producer_kind TEXT NOT NULL,producer_key TEXT NOT NULL,native_revision INTEGER NOT NULL,disposition TEXT NOT NULL,byte_count INTEGER NOT NULL CHECK(byte_count>0),chunk_count INTEGER NOT NULL CHECK(chunk_count>0),metadata_hash TEXT NOT NULL,PRIMARY KEY(sequence,ordinal),UNIQUE(sequence,family,native_key)) STRICT, WITHOUT ROWID`,
		`CREATE TABLE erasure_basis_chunks(sequence INTEGER NOT NULL,ordinal INTEGER NOT NULL,chunk INTEGER NOT NULL CHECK(chunk>0),bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 4096),PRIMARY KEY(sequence,ordinal,chunk),FOREIGN KEY(sequence,ordinal) REFERENCES erasure_basis_facts(sequence,ordinal) DEFERRABLE INITIALLY DEFERRED) STRICT, WITHOUT ROWID`,
		`CREATE TABLE erasure_basis_relations(sequence INTEGER NOT NULL,ordinal INTEGER NOT NULL,relation INTEGER NOT NULL CHECK(relation>0),predicate TEXT NOT NULL,target_family TEXT NOT NULL,target_native_key TEXT NOT NULL,target_revision INTEGER NOT NULL,PRIMARY KEY(sequence,ordinal,relation),FOREIGN KEY(sequence,ordinal) REFERENCES erasure_basis_facts(sequence,ordinal) DEFERRABLE INITIALLY DEFERRED) STRICT, WITHOUT ROWID`,
		`CREATE INDEX chain_identity ON erasure_basis_facts(family,native_key,sequence)`,
	}
	for _, table := range []string{"chain_seed", "erasure_basis_commits", "erasure_basis_facts", "erasure_basis_chunks", "erasure_basis_relations"} {
		for _, op := range []string{"UPDATE", "DELETE"} {
			defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_no_%s BEFORE %s ON %s BEGIN SELECT RAISE(ABORT,'immutable retained chain'); END`, table, op, op, table))
		}
		condition := `EXISTS(SELECT 1 FROM chain_seed)`
		if table != "chain_seed" {
			condition = `EXISTS(SELECT 1 FROM erasure_basis_commits WHERE sequence=NEW.sequence)`
		}
		defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_no_reseal BEFORE INSERT ON %s WHEN %s BEGIN SELECT RAISE(ABORT,'sealed retained chain'); END`, table, table, condition))
	}
	defs = append(defs, `CREATE TRIGGER chain_header_order BEFORE INSERT ON erasure_basis_commits BEGIN
 SELECT CASE WHEN NEW.sequence!=coalesce((SELECT max(sequence)+1 FROM erasure_basis_commits),2)
 OR NEW.fact_count!=(SELECT count(*) FROM erasure_basis_facts WHERE sequence=NEW.sequence)
 OR NEW.fact_count!=coalesce((SELECT max(ordinal) FROM erasure_basis_facts WHERE sequence=NEW.sequence),0)
 OR NEW.relation_count!=(SELECT count(*) FROM erasure_basis_relations WHERE sequence=NEW.sequence)
 THEN RAISE(ABORT,'retained chain order or count') END; END`)
	return defs
}

func validateErasureBasisChain(ctx context.Context, tx *sql.Tx) error {
	defs := erasureBasisChainDefinitions()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		return err
	}
	if n != len(defs) {
		return errErasureBasisChain
	}
	for _, ddl := range defs {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE sql=?`, ddl).Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			return errErasureBasisChain
		}
	}
	return nil
}

func openErasureBasisChainStore(ctx context.Context, path string, create bool, seed *erasureBasisRetainedBootstrapCut, maxBytes, maxRelations int64, admit scopepolicy.Admission) (*erasureBasisChainStore, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || seed == nil || admit == nil {
		return nil, errErasureBasisChain
	}
	r, err := seed.openReader(ctx, maxBytes, maxRelations)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	request, err := json.Marshal(struct{ Operation, Path, Seed string }{"retain_basis_chain", filepath.Clean(path), seed.summary.Digest})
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
	raw, err := json.Marshal(seed.summary)
	if err != nil {
		return nil, err
	}
	if n == 0 && create {
		for _, ddl := range erasureBasisChainDefinitions() {
			if _, err = tx.ExecContext(ctx, ddl); err != nil {
				return nil, err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO chain_seed VALUES(1,?)`, raw); err != nil {
			return nil, err
		}
	}
	if err = validateErasureBasisChain(ctx, tx); err != nil {
		return nil, err
	}
	var exact int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM chain_seed WHERE singleton=1 AND summary=?`, raw).Scan(&exact); err != nil {
		return nil, err
	}
	if exact != 1 {
		return nil, errErasureBasisChain
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	ok = true
	return &erasureBasisChainStore{db: db, seed: seed, maxBytes: maxBytes, maxRelations: maxRelations}, nil
}

type erasureBasisChainCommit struct {
	Header           erasureBasisCommitHeader
	Digest           string
	Facts, Relations int64
}

func readErasureBasisChainCommit(ctx context.Context, tx *sql.Tx, sequence int64) (erasureBasisChainCommit, error) {
	var c erasureBasisChainCommit
	var core, previous, digest, mode int64
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(core_id AS BLOB)),length(CAST(previous_hash AS BLOB)),length(CAST(commit_hash AS BLOB)),length(CAST(mode AS BLOB)) FROM erasure_basis_commits WHERE sequence=?`, sequence).Scan(&core, &previous, &digest, &mode)
	if err != nil {
		return c, err
	}
	if core != 36 || previous != 64 || digest != 64 || mode > 16 {
		return c, errErasureBasisChain
	}
	err = tx.QueryRowContext(ctx, `SELECT sequence,core_id,schema_version,rule_version,source_epoch,mode,previous_hash,fact_count,relation_count,commit_hash FROM erasure_basis_commits WHERE sequence=?`, sequence).Scan(&c.Header.Sequence, &c.Header.CoreID, &c.Header.SchemaVersion, &c.Header.RuleVersion, &c.Header.SourceEpoch, &c.Header.Mode, &c.Header.PreviousHash, &c.Facts, &c.Relations, &c.Digest)
	if err != nil {
		return c, err
	}
	if c.Facts < 0 || c.Relations < 0 || !validSHA256(c.Digest) {
		return c, errErasureBasisChain
	}
	return c, nil
}

func (s *erasureBasisChainStore) seedCommit() erasureBasisChainCommit {
	return erasureBasisChainCommit{s.seed.summary.Header, s.seed.summary.Digest, s.seed.summary.Cost.Facts, s.seed.summary.Cost.Relations}
}

// The caller pins native. No new native snapshot is opened, no MAX(sequence)
// substitutes for a verified chain, and no candidate is durable before admit.
func (s *erasureBasisChainStore) retainPinned(ctx context.Context, native *sql.Tx, sequence int64, admit scopepolicy.Admission) error {
	if ctx == nil || s == nil || s.db == nil || native == nil || sequence < 2 || admit == nil {
		return errErasureBasisChain
	}
	reader, err := s.openReader(ctx, sequence-1)
	if err != nil {
		return err
	}
	defer reader.Close()
	sourceSeed, err := readErasureBasisChainCommit(ctx, native, 1)
	if err != nil {
		return err
	}
	if sourceSeed != s.seedCommit() {
		return errErasureBasisChain
	}
	expected, err := readErasureBasisChainCommit(ctx, native, sequence)
	if err != nil {
		return err
	}
	previous := reader.cut
	if expected.Header.Sequence != sequence || expected.Header.CoreID != previous.Header.CoreID || expected.Header.SchemaVersion != previous.Header.SchemaVersion || expected.Header.RuleVersion != previous.Header.RuleVersion || expected.Header.SourceEpoch < previous.Header.SourceEpoch || expected.Header.PreviousHash != previous.Digest {
		return errErasureBasisChain
	}
	var cost erasureBasisPublicationCost
	visit := func(pos erasureBasisFactPosition, f erasureBasisSourceFact) error {
		priorSequence, priorOrdinal, priorVersion, e := reader.latestPosition(ctx, f.Family, f.NativeKey)
		if e != nil {
			return e
		}
		if priorVersion == math.MaxInt64 || pos.PriorSequence != priorSequence || pos.PriorOrdinal != priorOrdinal || pos.FactVersion != priorVersion+1 {
			return errErasureBasisChain
		}
		return addErasureBasisChainCost(&cost, pos, f)
	}
	if err = walkErasureBasisChainCommit(ctx, native, expected, s.maxBytes, s.maxRelations, visit); err != nil {
		return err
	}
	// End the pinned retained read before borrowing this single-connection DB for
	// append. The write transaction re-verifies the previous complete chain.
	if err = reader.Close(); err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		Operation string
		Sequence  int64
		Digest    string
		Cost      erasureBasisPublicationCost
	}{"retain_basis_transition", sequence, expected.Digest, cost})
	if err != nil {
		return err
	}
	if err = admit(ctx, payload); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	pinned, err := s.readerUsing(ctx, tx, sequence-1)
	if err != nil {
		return err
	}
	defer pinned.seed.Close()
	existing, e := readErasureBasisChainCommit(ctx, tx, sequence)
	retry := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if retry && existing != expected {
		return errErasureBasisChain
	}
	var count int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_commits WHERE sequence>?`, sequence).Scan(&count); err != nil {
		return err
	}
	// Old exact retries are allowed; a gap/new append behind another head is not.
	if !retry && count != 0 {
		return errErasureBasisChain
	}
	secondCost := erasureBasisPublicationCost{}
	err = walkErasureBasisChainCommit(ctx, native, expected, s.maxBytes, s.maxRelations, func(pos erasureBasisFactPosition, f erasureBasisSourceFact) error {
		ps, po, pv, e := pinned.latestPosition(ctx, f.Family, f.NativeKey)
		if e != nil {
			return e
		}
		if pv == math.MaxInt64 || pos.PriorSequence != ps || pos.PriorOrdinal != po || pos.FactVersion != pv+1 {
			return errErasureBasisChain
		}
		if e = addErasureBasisChainCost(&secondCost, pos, f); e != nil {
			return e
		}
		if retry {
			return compareErasureBasisChainFact(ctx, tx, sequence, pos, f, s.maxBytes, s.maxRelations)
		}
		return insertErasureBasisChainFact(ctx, tx, sequence, pos, f)
	})
	if err != nil {
		return err
	}
	if cost != secondCost {
		return errErasureBasisChain
	}
	if retry {
		if err = walkErasureBasisChainCommit(ctx, tx, existing, s.maxBytes, s.maxRelations, nil); err != nil {
			return err
		}
	} else {
		h := expected.Header
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_basis_commits VALUES(?,?,?,?,?,?,?,?,?,?)`, h.Sequence, h.CoreID, h.SchemaVersion, h.RuleVersion, h.SourceEpoch, h.Mode, h.PreviousHash, expected.Facts, expected.Relations, expected.Digest); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *erasureBasisChainStore) seedBinding(ctx context.Context, tx *sql.Tx) error {
	raw, err := json.Marshal(s.seed.summary)
	if err != nil {
		return err
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM chain_seed WHERE singleton=1 AND summary=?`, raw).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return errErasureBasisChain
	}
	return nil
}
