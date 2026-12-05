package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
	"github.com/mattn/go-sqlite3"
)

// Offline verification of a snapshot file (solo-operations-v1, "Snapshot and
// restore"; SOLO-09 integrity coverage of a copy). It never serves the file
// and never changes it: every check runs on a private scratch copy, because
// the FTS5 check of an external-content index against its content
// ("integrity-check" with rank 1) is a write statement SQLite refuses on a
// read-only connection, and PRAGMA integrity_check skips that comparison for
// external-content tables. The scratch needs free space of the snapshot size.
//
// A verdict reports only stable reason codes, counts, identities and
// digests, never memory content.

const (
	soloSnapshotValid   = "valid"
	soloSnapshotInvalid = "invalid"
)

// soloSnapshotFTSTables are the external-content FTS5 indexes of the schema.
var soloSnapshotFTSTables = []string{"atom_fts", "legacy_atom_fts"}

// VerifySoloSnapshot verifies the file at path on a scratch copy inside
// scratch, a directory private to the local owner, and compares every
// embedding generation with pinned, the installed package's model identity.
// An error means the verification itself could not run; a damaged or
// foreign file is a verdict "invalid" with named reasons.
func VerifySoloSnapshot(ctx context.Context, path, scratch string, pinned domain.EmbeddingIdentity) (domain.SoloSnapshotVerification, error) {
	v := domain.SoloSnapshotVerification{Verdict: soloSnapshotInvalid, Reasons: []string{}, FTS: []domain.SoloSnapshotIndexCheck{}, Embeddings: []domain.SoloSnapshotEmbeddingCheck{}}
	if !filepath.IsAbs(path) || !filepath.IsAbs(scratch) {
		return v, domain.Invalid("absolute snapshot and scratch paths are required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return v, err
	}
	if !info.Mode().IsRegular() {
		v.Reasons = append(v.Reasons, "not_a_regular_file")
		return v, nil
	}
	if info.Size() <= 0 || info.Size() > soloSnapshotLimit {
		v.Reasons = append(v.Reasons, "size_out_of_bounds")
		return v, nil
	}
	application, err := soloSnapshotHeader(path)
	if err != nil {
		v.Reasons = append(v.Reasons, "not_sqlite")
		return v, nil
	}
	if int64(application) != ApplicationID {
		v.Reasons = append(v.Reasons, "foreign_application_id")
		return v, nil
	}
	stage, err := newSoloSnapshotStage(scratch, soloVerifyStages)
	if err != nil {
		return v, err
	}
	defer stage.close()
	copied := stage.file("verify.db")
	sum, size, err := soloSnapshotScratchCopy(ctx, path, copied)
	if err != nil {
		return v, err
	}
	if err = verifySoloSnapshotCopy(ctx, copied, pinned, &v); err != nil {
		if !soloSnapshotCorrupt(err) {
			return v, err
		}
		// SQLite itself found the file damaged: a verdict, not a failure.
		v.Facts, v.FTS, v.Embeddings, v.Model = nil, []domain.SoloSnapshotIndexCheck{}, []domain.SoloSnapshotEmbeddingCheck{}, ""
		v.Reasons = append(v.Reasons, "sqlite_integrity")
	}
	if v.Facts != nil {
		v.Facts.SHA256, v.Facts.Bytes = sum, size
		if size != v.Facts.Pages*v.Facts.PageSize {
			v.Reasons = append(v.Reasons, "size_differs_from_page_count")
		}
	}
	if len(v.Reasons) == 0 {
		v.Verdict = soloSnapshotValid
	}
	return v, nil
}

// soloSnapshotCorrupt reports SQLite's own verdict that a file is damaged or
// not a database, wherever in the checks it surfaced.
func soloSnapshotCorrupt(err error) bool {
	var e sqlite3.Error
	return errors.As(err, &e) && (e.Code == sqlite3.ErrCorrupt || e.Code == sqlite3.ErrNotADB)
}

// soloSnapshotScratchCopy copies the file privately and returns the digest of
// exactly the bytes copied, which are the bytes verified.
func soloSnapshotScratchCopy(ctx context.Context, source, destination string) (string, int64, error) {
	in, err := os.Open(source)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	buffer := make([]byte, 1<<20)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		n, readErr := in.Read(buffer)
		if n > 0 {
			if total += int64(n); total > soloSnapshotLimit {
				err = domain.Fail("backpressure", "the snapshot is larger than the 1 GiB snapshot limit")
				break
			}
			_, _ = h.Write(buffer[:n])
			if _, err = out.Write(buffer[:n]); err != nil {
				break
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			err = readErr
			break
		}
	}
	err = errors.Join(err, out.Close())
	if err != nil {
		if soloStorageFull(err) {
			return "", 0, errors.Join(domain.Fail("backpressure", "storage is full: verification needs free space of the snapshot size"), err)
		}
		return "", 0, err
	}
	if err = secureSnapshotFile(destination); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), total, nil
}

// verifySoloSnapshotCopy runs every check on the private scratch copy. The
// exact schema catalog is authenticated before any table is read.
func verifySoloSnapshotCopy(ctx context.Context, path string, pinned domain.EmbeddingIdentity, v *domain.SoloSnapshotVerification) error {
	registerVec.Do(vec.Auto)
	db, err := sql.Open("sqlite3", sqliteFileURI(path, url.Values{"mode": {"rw"}, "_busy_timeout": {"0"}}))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "PRAGMA trusted_schema=OFF; PRAGMA cache_size=-8192; PRAGMA temp_store=MEMORY"); err != nil {
		return err
	}
	var application int64
	var version int
	if err = conn.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&application); err != nil {
		v.Reasons = append(v.Reasons, "not_sqlite")
		return nil
	}
	if application != ApplicationID {
		v.Reasons = append(v.Reasons, "foreign_application_id")
		return nil
	}
	if err = conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		v.Reasons = append(v.Reasons, "not_sqlite")
		return nil
	}
	switch {
	case version > SchemaVersion:
		v.Reasons = append(v.Reasons, "future_schema_version")
		return nil
	case version < SchemaVersion:
		v.Reasons = append(v.Reasons, "older_schema_version")
		return nil
	}
	if verifyLedger(ctx, conn, migrations) != nil {
		v.Reasons = append(v.Reasons, "migration_ledger_mismatch")
		return nil
	}
	if verifyCutoverSchemaMode(ctx, conn, SchemaVersion, false) != nil {
		v.Reasons = append(v.Reasons, "schema_catalog_mismatch")
		return nil
	}
	var integrity string
	if err = conn.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&integrity); err != nil || integrity != "ok" {
		// A structurally damaged file is not read any further.
		v.Reasons = append(v.Reasons, "sqlite_integrity")
		return nil
	}
	facts, err := soloSnapshotQueryFacts(ctx, conn)
	if err != nil {
		var typed *domain.Error
		if errors.As(err, &typed) {
			code, _, _ := strings.Cut(typed.Message, ":")
			if code == "" || strings.Contains(code, " ") {
				code = "facts_unavailable"
			}
			v.Reasons = append(v.Reasons, code)
			return nil
		}
		return err
	}
	v.Facts = &facts
	if bad, e := soloSnapshotAny(ctx, conn, `PRAGMA foreign_key_check`); e != nil || bad {
		v.Reasons = append(v.Reasons, "foreign_keys")
	}
	validation, reasons, err := soloRestoreIndexValidation(ctx, conn, conn, facts.Embeddings, pinned)
	if err != nil {
		return err
	}
	v.FTS, v.Embeddings, v.Model = validation.FTS, validation.Embeddings, validation.Model
	v.Reasons = append(v.Reasons, reasons...)
	return ctx.Err()
}

type soloSnapshotExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// soloRestoreIndexValidation checks the index consistency of a store copy:
// each FTS index against its content (only when exec is a writable
// connection or transaction; a read-only one reports "checked_at_apply"),
// durable vectors against their generation, and each generation's model
// identity against pinned. A different model is named, not refused: its
// vectors are not reused by this package. The reasons are inconsistencies.
func soloRestoreIndexValidation(ctx context.Context, q soloSnapshotQuerier, exec soloSnapshotExecutor, generations []domain.SoloSnapshotGeneration, pinned domain.EmbeddingIdentity) (domain.SoloRestoreValidation, []string, error) {
	v := domain.SoloRestoreValidation{FTS: []domain.SoloSnapshotIndexCheck{}, Embeddings: []domain.SoloSnapshotEmbeddingCheck{}, Model: "no_embeddings"}
	var reasons []string
	add := func(reason string) {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	for _, table := range soloSnapshotFTSTables {
		check := domain.SoloSnapshotIndexCheck{Table: table, Result: "consistent"}
		if exec == nil {
			check.Result = "checked_at_apply"
		} else if _, e := exec.ExecContext(ctx, `INSERT INTO `+table+`(`+table+`,rank) VALUES('integrity-check',1)`); e != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return v, nil, ctxErr
			}
			if soloSnapshotCorrupt(e) || strings.Contains(e.Error(), "malformed") {
				check.Result = "inconsistent"
				add("fts_inconsistent")
			} else {
				return v, nil, e
			}
		}
		v.FTS = append(v.FTS, check)
	}
	if orphans, e := soloSnapshotCount(ctx, q, `SELECT count(*) FROM atom_embeddings e WHERE NOT EXISTS(SELECT 1 FROM embedding_generations g WHERE g.id=e.generation_id)`); e != nil || orphans > 0 {
		add("embedding_generation_missing")
	}
	if orphans, e := soloSnapshotCount(ctx, q, `SELECT count(*) FROM atom_vec_rows r WHERE NOT EXISTS(SELECT 1 FROM embedding_generations g WHERE g.id=r.generation_id)`); e != nil || orphans > 0 {
		add("vector_row_orphan")
	}
	for _, g := range generations {
		check, found, err := soloSnapshotGenerationCheck(ctx, q, g, pinned)
		if err != nil {
			return v, nil, err
		}
		v.Embeddings = append(v.Embeddings, check)
		for _, reason := range found {
			add(reason)
		}
		switch {
		case check.Model == "differs":
			v.Model = "model_differs"
		case v.Model == "no_embeddings":
			v.Model = "embeddings_reusable"
		}
	}
	return v, reasons, nil
}

// soloSnapshotGenerationCheck checks one generation's durable vectors against
// its declared dimension and its stable row mapping, and its derived native
// index against that mapping. A missing or stale native index is rebuildable
// from the durable vectors and is named, not refused.
func soloSnapshotGenerationCheck(ctx context.Context, conn soloSnapshotQuerier, g domain.SoloSnapshotGeneration, pinned domain.EmbeddingIdentity) (domain.SoloSnapshotEmbeddingCheck, []string, error) {
	check := domain.SoloSnapshotEmbeddingCheck{Generation: g.ID, Result: "consistent", Model: "reusable"}
	if g.Identity != pinned {
		check.Model = "differs"
	}
	var reasons []string
	bytes := int64(g.Identity.Dimensions) * 4
	counts := []struct {
		reason, query string
		args          []any
	}{
		{"vector_byte_length", `SELECT count(*) FROM atom_embeddings WHERE generation_id=? AND (typeof(vector)<>'blob' OR length(vector)<>?)`, []any{g.ID, bytes}},
		// Only legacy atoms enter the nearest-neighbor index; protected
		// vectors are ranked exactly from atom_embeddings and have no mapping.
		{"vector_row_missing", `SELECT count(*) FROM atom_embeddings e JOIN atoms a ON a.id=e.atom_id WHERE e.generation_id=? AND a.authorization_model='legacy' AND NOT EXISTS(SELECT 1 FROM atom_vec_rows r WHERE r.generation_id=e.generation_id AND r.atom_id=e.atom_id)`, []any{g.ID}},
		{"vector_row_orphan", `SELECT count(*) FROM atom_vec_rows r WHERE r.generation_id=? AND NOT EXISTS(SELECT 1 FROM atom_embeddings e WHERE e.generation_id=r.generation_id AND e.atom_id=r.atom_id)`, []any{g.ID}},
	}
	for _, c := range counts {
		n, err := soloSnapshotCount(ctx, conn, c.query, c.args...)
		if err != nil {
			return check, nil, err
		}
		if n > 0 {
			reasons = append(reasons, c.reason)
		}
	}
	if len(reasons) > 0 {
		check.Result = reasons[0]
		return check, reasons, nil
	}
	var present bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)`, vecTable(g.ID)).Scan(&present); err != nil {
		return check, nil, err
	}
	if !present || g.VecIndexVersion != vecIndexVersion {
		check.Result = "index_rebuild_needed"
		return check, nil, nil
	}
	table := vecTable(g.ID)
	indexed, err := soloSnapshotCount(ctx, conn, `SELECT count(*) FROM `+table)
	if err != nil {
		check.Result = "vector_index_unreadable"
		return check, []string{"vector_index_unreadable"}, nil
	}
	orphans, err := soloSnapshotCount(ctx, conn, `SELECT count(*) FROM `+table+` v WHERE NOT EXISTS(SELECT 1 FROM atom_vec_rows r WHERE r.vec_rowid=v.rowid AND r.generation_id=?)`, g.ID)
	if err != nil || orphans > 0 {
		check.Result = "vector_index_orphan"
		return check, []string{"vector_index_orphan"}, nil
	}
	if indexed != g.VectorRows {
		// Derived only: the durable vectors are complete and consistent.
		check.Result = "index_rebuild_needed"
	}
	return check, nil, nil
}

func soloSnapshotCount(ctx context.Context, conn soloSnapshotQuerier, query string, args ...any) (int64, error) {
	var n int64
	err := conn.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

func soloSnapshotAny(ctx context.Context, conn *sql.Conn, query string) (bool, error) {
	rows, err := conn.QueryContext(ctx, query)
	if err != nil {
		return false, err
	}
	found := rows.Next()
	return found, errors.Join(rows.Err(), rows.Close())
}

// Artifact sources a restore reports.
const (
	SoloArtifactIntegrityComplete   = "integrity_complete"
	SoloArtifactIntegrityIncomplete = "integrity_incomplete"
	SoloArtifactIntegrityFindings   = "integrity_findings"
)

// soloRestoreArtifactSource names what had been verified about an integrity
// artifact when it is restored: a job that completed without findings, one
// that has not completed, or one with findings or a failed step.
func soloRestoreArtifactSource(ctx context.Context, q soloSnapshotQuerier, artifact string) (string, error) {
	var job string
	if err := q.QueryRowContext(ctx, `SELECT job_id FROM solo_integrity_jobs WHERE artifact_id=?`, artifact).Scan(&job); err != nil {
		return "", err
	}
	var state sql.NullString
	var findings bool
	if err := q.QueryRowContext(ctx, `SELECT (SELECT state FROM solo_integrity_steps WHERE job_id=? ORDER BY step DESC LIMIT 1),
 EXISTS(SELECT 1 FROM solo_integrity_steps s JOIN solo_payloads p ON p.payload_id=s.findings_payload_id WHERE s.job_id=? AND p.payload_state='present'
 AND CASE WHEN json_valid(p.content) THEN json_type(p.content,'$.value')='array' AND json_array_length(p.content,'$.value')>0 ELSE 1 END)`, job, job).Scan(&state, &findings); err != nil {
		return "", err
	}
	switch {
	case findings || state.String == "failed":
		return SoloArtifactIntegrityFindings, nil
	case state.String == "complete":
		return SoloArtifactIntegrityComplete, nil
	}
	return SoloArtifactIntegrityIncomplete, nil
}

// soloRestoreArtifactFacts reads the wider cutoffs from the authenticated
// artifact image itself; its bytes and digest are the witness's.
func soloRestoreArtifactFacts(ctx context.Context, a *soloIntegrityReportArtifact, w soloIntegrityJobWitness) (domain.SoloSnapshotFacts, error) {
	if a == nil || a.tx == nil {
		return domain.SoloSnapshotFacts{}, soloIntegrityJobFailure()
	}
	facts, err := soloSnapshotQueryFacts(ctx, a.tx)
	if err != nil {
		return facts, err
	}
	facts.SHA256, facts.Bytes = w.Snapshot.SHA256, w.Snapshot.Bytes
	return facts, nil
}
