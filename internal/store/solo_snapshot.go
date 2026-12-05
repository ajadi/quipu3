package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// The Solo snapshot operation (solo-operations-v1, "Snapshot and restore"):
// a WAL-consistent physical copy of the owned store made with the existing
// exclusive-owner VACUUM INTO, published without replacement, and described
// by facts read from the copy itself. It is not an integrity job and makes no
// content claim: its receipt says content_proof "not_run".
//
// The copy runs under the Store's authority read reservation, so physical
// erasure cleanup (which takes it as writer) cannot run while bytes are
// copied, and a store with an erasure whose local cleanup has not reached its
// backup phase is refused: until then a wholesale copy could still carry bytes
// the owner asked to remove. VACUUM INTO copies live rows only, never free
// pages. Ordinary writers continue in WAL mode; the copy is the read
// transaction's state.

// soloSnapshotLimit is the integrity and restore size cap shared by every
// Solo store copy.
const soloSnapshotLimit = soloIntegritySnapshotLimit

// soloSnapshotChecked names the checks every minted copy passed.
var soloSnapshotChecked = []string{"application_id", "core_identity", "migration_ledger", "schema_version", "sqlite_integrity_check"}

// soloSnapshotNotRecorded names the contract cutoffs this schema has no
// record of; they are stated rather than invented.
var soloSnapshotNotRecorded = []string{"client_grant_revocation_head", "erasure_journal_head", "fts_generation"}

// soloSnapshotLocks serializes snapshot minting per Core in this process; the
// exclusive owner lease already excludes every other process.
var soloSnapshotLocks sync.Map

func soloSnapshotLock(core string) *sync.Mutex {
	lock, _ := soloSnapshotLocks.LoadOrStore(core, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

func soloSnapshotUnavailable(reason string) error {
	return domain.Fail("not_available", "snapshot "+reason)
}

// MintSoloSnapshot copies the owned store to destination, a new path in a
// directory private to the local owner, and returns the facts read from the
// copy. The caller's current callback re-proves the owner before and after
// the copy; admission is the WritePolicy decision over the copy's metadata.
// The authority is owner GET and WRITE on the selected project plus the
// exclusive owner lease; no content proof is run.
func (s *Store) MintSoloSnapshot(parent context.Context, principal, binding string, selector scopepolicy.Selector, destination string, current func(context.Context, string) error, admit scopepolicy.Admission) (domain.SoloSnapshotFacts, error) {
	if s == nil {
		return domain.SoloSnapshotFacts{}, soloSnapshotUnavailable("requires an open store")
	}
	lock := soloSnapshotLock(s.identity)
	lock.Lock()
	defer lock.Unlock()
	facts, err := s.mintSoloSnapshot(parent, principal, binding, selector, destination, current, admit)
	return facts, soloStorageBackpressure(err)
}

func (s *Store) mintSoloSnapshot(parent context.Context, principal, binding string, selector scopepolicy.Selector, destination string, current func(context.Context, string) error, admit scopepolicy.Admission) (facts domain.SoloSnapshotFacts, err error) {
	if current == nil || admit == nil || !scopepolicy.Text(principal) || len(principal) > 512 || !scopepolicy.Text(binding) || len(binding) > 128 ||
		!filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return facts, domain.Invalid("invalid snapshot admission")
	}
	if s.owner == nil {
		return facts, soloSnapshotUnavailable("requires the exclusive local owner of the store")
	}
	if strings.EqualFold(filepath.Clean(destination), filepath.Clean(s.path)) || strings.HasPrefix(strings.ToLower(destination), strings.ToLower(s.path)+"-") {
		return facts, domain.Invalid("snapshot destination must differ from the store and its journals")
	}
	if err = current(parent, principal); err != nil {
		return facts, err
	}
	if err = s.lockClientReadAuthority(parent); err != nil {
		return facts, err
	}
	defer s.authority.RUnlock()
	g, err := s.beginLeaseReadTransaction(parent)
	if err != nil {
		return facts, err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	owner := soloIntakeAdmission{principal: principal, binding: binding, selector: selector}
	owner, _, _, expiry, err := s.correctAuthority(parent, g.tx, owner, nil, 0)
	if err != nil {
		return facts, err
	}
	ctx, cancel := context.WithDeadline(parent, expiry)
	defer cancel()
	var unfinished bool
	if err = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts r WHERE NOT EXISTS(SELECT 1 FROM erasure_gc c WHERE c.receipt_id=r.receipt_id AND c.phase IN ('backups','complete')))`).Scan(&unfinished); err != nil {
		return facts, err
	}
	if unfinished {
		return facts, soloSnapshotUnavailable("waits until the local cleanup of every erasure has reached its backup phase")
	}
	var pages, pageSize int64
	if err = g.tx.QueryRowContext(ctx, `SELECT page_count,page_size FROM pragma_page_count,pragma_page_size`).Scan(&pages, &pageSize); err != nil {
		return facts, err
	}
	if pageSize <= 0 || pages <= 0 || pages > soloSnapshotLimit/pageSize {
		return facts, domain.Fail("backpressure", "the store is larger than the 1 GiB snapshot limit")
	}
	if err = admitAuthorization(ctx, admit, map[string]any{"operation": "snapshot", "core_id": s.identity, "principal": principal, "binding": binding, "project_scope": selector.CurrentProject}); err != nil {
		return facts, err
	}
	// The read transaction proved authority; the copy reads its own
	// consistent state on a separate connection.
	if err = g.close(); err != nil {
		return facts, err
	}
	facts, err = s.soloSnapshotCopy(ctx, destination)
	if err != nil {
		return facts, err
	}
	if err = current(ctx, principal); err != nil {
		return domain.SoloSnapshotFacts{}, errors.Join(err, soloSnapshotRemove(destination, facts))
	}
	return facts, nil
}

// soloSnapshotCopy stages VACUUM INTO beside destination, validates and
// describes the staged copy, then publishes it with a no-replace hard link.
// Any failure leaves the source, an existing destination and every earlier
// artifact untouched; the private staging directory is removed, and one a
// killed process left is removed by the next operation (soloSnapshotStage).
func (s *Store) soloSnapshotCopy(ctx context.Context, destination string) (facts domain.SoloSnapshotFacts, err error) {
	if _, err = os.Lstat(destination); err == nil {
		return facts, domain.Fail("conflict", "snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return facts, err
	}
	stage, err := newSoloSnapshotStage(filepath.Dir(destination), soloSnapshotStages)
	if err != nil {
		return facts, errors.Join(domain.Fail("storage_error", "snapshot staging cannot be created or secured"), err)
	}
	defer stage.close()
	staged := stage.file("snapshot.db")
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return facts, err
	}
	_, err = conn.ExecContext(ctx, "VACUUM INTO ?", staged)
	err = errors.Join(err, conn.Close())
	if err != nil {
		if soloStorageFull(err) {
			return facts, errors.Join(domain.Fail("backpressure", "storage is full: a snapshot needs free space about the size of the store"), err)
		}
		if e := ctx.Err(); e != nil {
			return facts, e
		}
		return facts, errors.Join(domain.Fail("storage_error", "snapshot copy failed"), err)
	}
	if err = secureSnapshotFile(staged); err != nil {
		return facts, domain.Fail("storage_error", "snapshot cannot be secured")
	}
	if err = validateSnapshot(ctx, staged, s.identity); err != nil {
		return facts, err
	}
	if facts, err = ReadSoloSnapshotFacts(ctx, staged); err != nil {
		return facts, err
	}
	if facts.CoreID != s.identity || facts.SchemaVersion != SchemaVersion {
		return domain.SoloSnapshotFacts{}, domain.Fail("storage_error", "snapshot identity validation failed")
	}
	if err = publishSnapshotNoReplace(staged, destination); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			return domain.SoloSnapshotFacts{}, domain.Fail("conflict", "snapshot destination already exists")
		}
		return domain.SoloSnapshotFacts{}, err
	}
	return facts, nil
}

// soloSnapshotRemove withdraws a copy this operation published, and only
// that copy: the name must still be a file of exactly the recorded bytes.
func soloSnapshotRemove(path string, facts domain.SoloSnapshotFacts) error {
	info, err := soloIntegrityArtifactVerify(context.Background(), path, facts.Bytes, facts.SHA256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return soloIntegrityArtifactRemove(path, info)
}

// soloSnapshotHash streams the whole file once; the copy is private and no
// longer written, so its bytes are the bytes the facts describe.
func soloSnapshotHash(ctx context.Context, path string, limit int64) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	buffer := make([]byte, 1<<20)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return "", 0, err
		}
		n, readErr := f.Read(buffer)
		if n > 0 {
			if total += int64(n); total > limit {
				return "", 0, domain.Fail("backpressure", "the snapshot is larger than the 1 GiB snapshot limit")
			}
			_, _ = h.Write(buffer[:n])
		}
		if errors.Is(readErr, io.EOF) {
			return hex.EncodeToString(h.Sum(nil)), total, nil
		}
		if readErr != nil {
			return "", 0, readErr
		}
	}
}

// openSoloSnapshotFile opens a finished copy for reading only. immutable keeps
// SQLite from creating -wal or -shm files beside it or consulting any.
func openSoloSnapshotFile(ctx context.Context, path string) (*sql.DB, *sql.Conn, error) {
	registerVec.Do(vec.Auto)
	db, err := sql.Open("sqlite3", sqliteFileURI(path, url.Values{"mode": {"ro"}, "immutable": {"1"}, "_busy_timeout": {"0"}}))
	if err != nil {
		return nil, nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, nil, errors.Join(err, db.Close())
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-8192; PRAGMA temp_store=MEMORY"); err != nil {
		return nil, nil, errors.Join(err, conn.Close(), db.Close())
	}
	return db, conn, nil
}

// soloSnapshotHeader reads the application id from the file header without
// SQLite, so a foreign or damaged file is named before SQLite parses it.
func soloSnapshotHeader(path string) (application uint32, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	header := make([]byte, 100)
	if _, err = io.ReadFull(f, header); err != nil {
		return 0, domain.Fail("invalid_argument", "not a SQLite database file")
	}
	if string(header[:16]) != "SQLite format 3\x00" {
		return 0, domain.Fail("invalid_argument", "not a SQLite database file")
	}
	return uint32(header[68])<<24 | uint32(header[69])<<16 | uint32(header[70])<<8 | uint32(header[71]), nil
}

// ReadSoloSnapshotFacts describes a finished copy of a current-schema store
// from the copy alone. It refuses another application or schema by name and
// reads no memory content: every value is a count, sequence, identity or
// digest.
func ReadSoloSnapshotFacts(ctx context.Context, path string) (facts domain.SoloSnapshotFacts, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return facts, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > soloSnapshotLimit {
		return facts, domain.Fail("invalid_argument", "a snapshot must be a regular file of at most 1 GiB")
	}
	db, conn, err := openSoloSnapshotFile(ctx, path)
	if err != nil {
		return facts, err
	}
	defer func() { err = errors.Join(err, conn.Close(), db.Close()) }()
	if facts, err = soloSnapshotQueryFacts(ctx, conn); err != nil {
		return facts, err
	}
	if facts.SHA256, facts.Bytes, err = soloSnapshotHash(ctx, path, soloSnapshotLimit); err != nil {
		return domain.SoloSnapshotFacts{}, err
	}
	if facts.Bytes != facts.Pages*facts.PageSize {
		return domain.SoloSnapshotFacts{}, domain.Fail("invalid_argument", "snapshot file size differs from its page count")
	}
	return facts, nil
}

type soloSnapshotQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func soloSnapshotQueryFacts(ctx context.Context, q soloSnapshotQuerier) (facts domain.SoloSnapshotFacts, err error) {
	var version int
	if err = q.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&facts.ApplicationID); err != nil {
		return facts, err
	}
	if facts.ApplicationID != ApplicationID {
		return facts, domain.Fail("invalid_argument", "foreign_application_id: the file is not a Quipu store")
	}
	if err = q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return facts, err
	}
	facts.SchemaVersion = version
	switch {
	case version > SchemaVersion:
		return facts, domain.Fail("invalid_argument", "future_schema_version: the snapshot was made by a newer Quipu")
	case version < SchemaVersion:
		return facts, domain.Fail("invalid_argument", "older_schema_version: open the snapshot with the version that made it")
	}
	if err = q.QueryRowContext(ctx, `SELECT page_count,page_size FROM pragma_page_count,pragma_page_size`).Scan(&facts.Pages, &facts.PageSize); err != nil {
		return facts, err
	}
	if err = q.QueryRowContext(ctx, `SELECT core_id FROM core_metadata WHERE singleton=1`).Scan(&facts.CoreID); err != nil || domain.ValidateID(facts.CoreID) != nil {
		return facts, errors.Join(domain.Fail("invalid_argument", "core_identity_missing: the snapshot has no valid Core identity"), err)
	}
	if facts.LedgerSHA256, err = soloSnapshotLedgerDigest(ctx, q); err != nil {
		return facts, err
	}
	rows, err := q.QueryContext(ctx, `SELECT project_id FROM project_registry ORDER BY project_id LIMIT ?`, domain.SoloSnapshotMaxProjects+1)
	if err != nil {
		return facts, err
	}
	facts.Projects = []string{}
	for rows.Next() {
		var project string
		if err = rows.Scan(&project); err != nil {
			break
		}
		facts.Projects = append(facts.Projects, project)
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return facts, err
	}
	if len(facts.Projects) > domain.SoloSnapshotMaxProjects {
		return facts, domain.Fail("backpressure", "the snapshot registers more projects than a snapshot manifest describes")
	}
	c, h, p, d := &facts.Canonical, &facts.ReceiptHeads, &facts.Pending, &facts.Derived
	scalars := []struct {
		query string
		into  []any
	}{
		{`SELECT MAX((SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts),(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history))`, []any{&facts.ReceiptCutoff}},
		{`SELECT count(*),COALESCE(MAX(rowid),0) FROM atoms`, []any{&c.Atoms, &c.AtomSequence}},
		{`SELECT COALESCE(MAX(rowid),0) FROM events`, []any{&c.EventSequence}},
		{`SELECT COALESCE(MAX(rowid),0) FROM intake_events`, []any{&c.IntakeSequence}},
		{`SELECT COALESCE(MAX(event_id),0) FROM membership_events`, []any{&c.MembershipSequence}},
		{`SELECT COALESCE((SELECT revision FROM authorization_config WHERE singleton=1),0)`, []any{&c.AuthorizationRevision}},
		{`SELECT count(*) FROM solo_commands`, []any{&c.SoloCommands}},
		{`SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts`, []any{&h.ErasureReceipt}},
		{`SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history`, []any{&h.ErasureRestoreHistory}},
		{`SELECT COALESCE(MAX(ordinal),0),COALESCE((SELECT disposition FROM erasure_restore_audits ORDER BY ordinal DESC LIMIT 1),'') FROM erasure_restore_audits`, []any{&h.RestoreAudit, &h.RestoreAuditDisposition}},
		{`SELECT count(*) FROM source_retention_receipts`, []any{&h.SourceRetentionReceipts}},
		{`SELECT count(*) FROM source_lifecycle_receipts`, []any{&h.SourceLifecycleReceipts}},
		{`SELECT COALESCE(SUM(s.state NOT IN ('complete','failed')),0),COALESCE(SUM(s.state='recovery_required'),0) FROM solo_commands c JOIN solo_command_steps s ON s.command_id=c.command_id AND s.step=(SELECT MAX(x.step) FROM solo_command_steps x WHERE x.command_id=c.command_id)`, []any{&p.UnfinishedCommands, &p.RecoveryRequiredCommands}},
		{`SELECT count(*) FROM intake_outbox WHERE delivered_at IS NULL`, []any{&p.IntakeOutbox}},
		{`SELECT count(*) FROM maintenance_jobs WHERE state IN ('pending','running')`, []any{&p.MaintenanceJobs}},
		{`SELECT count(*) FROM embedding_reindex_items WHERE completed_at IS NULL`, []any{&p.EmbeddingReindex}},
		{`SELECT count(*) FROM erasure_receipts r WHERE NOT EXISTS(SELECT 1 FROM erasure_gc g WHERE g.receipt_id=r.receipt_id AND g.phase='complete')`, []any{&p.ErasureCleanup}},
		{`SELECT COALESCE((SELECT sequence FROM state_checkpoint WHERE singleton=1),0),COALESCE((SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1),0)`, []any{&d.StateSequence, &d.StateHorizon}},
		{`SELECT COALESCE(MAX(horizon_sequence),0) FROM state_retention_checkpoints`, []any{&d.StateRetentionHorizon}},
		{`SELECT COALESCE((SELECT id FROM embedding_generations WHERE status='active'),0)`, []any{&d.ActiveEmbeddingGeneration}},
		{`SELECT count(*),COALESCE(SUM(revoked_at IS NULL),0) FROM client_grants`, []any{&facts.ClientGrants.Total, &facts.ClientGrants.Active}},
	}
	for _, scalar := range scalars {
		if err = q.QueryRowContext(ctx, scalar.query).Scan(scalar.into...); err != nil {
			return facts, err
		}
	}
	if facts.Embeddings, err = soloSnapshotGenerations(ctx, q); err != nil {
		return facts, err
	}
	facts.NotRecorded = append([]string(nil), soloSnapshotNotRecorded...)
	return facts, nil
}

// soloSnapshotLedgerDigest is the SHA-256 of the ordered "version:checksum"
// lines of the copy's migration ledger.
func soloSnapshotLedgerDigest(ctx context.Context, q soloSnapshotQuerier) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT version,checksum FROM schema_migrations ORDER BY version LIMIT ?`, SchemaVersion+1)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n := 0
	for rows.Next() {
		var version int
		var checksum string
		if err = rows.Scan(&version, &checksum); err != nil {
			break
		}
		n++
		_, _ = io.WriteString(h, strconv.Itoa(version)+":"+checksum+"\n")
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return "", err
	}
	if n != SchemaVersion {
		return "", domain.Fail("invalid_argument", "migration_ledger_mismatch: the snapshot's migration ledger is incomplete")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func soloSnapshotGenerations(ctx context.Context, q soloSnapshotQuerier) ([]domain.SoloSnapshotGeneration, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.id,g.model_id,g.model_revision,g.dimensions,g.adapter_version,g.preparation,g.status,g.vec_index_version,
 (SELECT count(*) FROM atom_embeddings e WHERE e.generation_id=g.id),(SELECT count(*) FROM atom_vec_rows r WHERE r.generation_id=g.id)
 FROM embedding_generations g ORDER BY g.id LIMIT ?`, domain.SoloSnapshotMaxGenerations+1)
	if err != nil {
		return nil, err
	}
	out := []domain.SoloSnapshotGeneration{}
	for rows.Next() {
		var g domain.SoloSnapshotGeneration
		if err = rows.Scan(&g.ID, &g.Identity.ModelID, &g.Identity.ModelRevision, &g.Identity.Dimensions, &g.Identity.AdapterVersion, &g.Identity.Preparation, &g.Status, &g.VecIndexVersion, &g.Vectors, &g.VectorRows); err != nil {
			break
		}
		out = append(out, g)
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(out) > domain.SoloSnapshotMaxGenerations {
		return nil, domain.Fail("backpressure", "the snapshot holds more embedding generations than a snapshot manifest describes")
	}
	return out, nil
}

// soloSnapshotRecord is the durable record of a snapshot command: a private
// file beside its artifact in the integrity artifact directory. The store
// database is deliberately not written. A solo_commands row of operation
// snapshot lies outside the integrity history proofs, so on a store that
// integrity supports only through those proofs (one with a locally cleaned
// erasure) it would make integrity.start refuse the store by name; on any
// store it would advance the policy epoch and end a running integrity job.
type soloSnapshotRecord struct {
	Version       string                     `json:"version"`
	CommandID     string                     `json:"command_id"`
	RequestDigest string                     `json:"request_digest"`
	CoreID        string                     `json:"core_id"`
	Principal     string                     `json:"principal"`
	Binding       string                     `json:"binding"`
	Project       string                     `json:"project_scope"`
	Receipt       domain.SoloSnapshotReceipt `json:"receipt"`
}

const soloSnapshotRecordVersion = "solo-snapshot-record/v1"
const soloSnapshotRecordLimit = 64 << 10

func soloSnapshotRecordPath(root, command string) string {
	return filepath.Join(root, "snapshot-"+command+".json")
}

// SoloSnapshotArtifactPath is where the trusted local composition finds the
// artifact a snapshot receipt names. It is never derived from request data.
func SoloSnapshotArtifactPath(root, artifact string) (string, error) {
	n, err := soloIntegrityArtifactNames(root, artifact)
	if err != nil {
		return "", domain.Invalid("invalid snapshot artifact")
	}
	return n.Final, nil
}

func soloSnapshotRequestDigest(selector scopepolicy.Selector, command string) (string, error) {
	raw, err := json.Marshal(map[string]any{"version": "solo-request/v1", "operation": "snapshot", "selector": selector, "arguments": struct{}{}, "command_id": command})
	if err != nil {
		return "", err
	}
	return soloDigest(raw), nil
}

func readSoloSnapshotRecord(path string) (soloSnapshotRecord, bool, error) {
	var r soloSnapshotRecord
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > soloSnapshotRecordLimit {
		return r, false, soloIntegrityArtifactConflict()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return r, false, err
	}
	if domain.DecodeExactJSON(raw, &r, soloSnapshotRecordLimit) != nil || r.Version != soloSnapshotRecordVersion {
		return r, false, soloIntegrityArtifactConflict()
	}
	return r, true, nil
}

// writeSoloSnapshotRecord publishes the record privately without replacing
// any file: staged in its own private directory, then hard-linked.
func writeSoloSnapshotRecord(path string, r soloSnapshotRecord) error {
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > soloSnapshotRecordLimit {
		return domain.Fail("backpressure", "snapshot record exceeds its bound")
	}
	return writeSoloSnapshotStaged(path, "record.json", raw)
}

// PublishSoloSnapshotManifest publishes a snapshot manifest the way every
// other snapshot step publishes (solo-operations-v1): written and synced in a
// private stage, then hard-linked to path without replacing a file. A kill at
// any point therefore leaves either no manifest or the complete one, never a
// partial file under the manifest's name. An existing path is a conflict.
func PublishSoloSnapshotManifest(path string, raw []byte) error {
	err := writeSoloSnapshotStaged(path, "manifest.json", raw)
	if errors.Is(err, os.ErrExist) {
		return domain.Fail("conflict", "destination already exists")
	}
	return err
}

// writeSoloSnapshotStaged writes raw as the stage file name, syncs and
// secures it, then hard-links it to path. The stage is removed on return; a
// stage left by a kill is swept by the next stage in the same directory.
func writeSoloSnapshotStaged(path, name string, raw []byte) error {
	stage, err := newSoloSnapshotStage(filepath.Dir(path), soloSnapshotStages)
	if err != nil {
		return err
	}
	defer stage.close()
	staged := stage.file(name)
	f, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err = secureSnapshotFile(staged); err != nil {
		return err
	}
	return os.Link(staged, path)
}

// DeliverSoloSnapshot is the owner-only snapshot operation. A command ID is
// minted once: a retry of the same request publishes the recorded receipt
// while its artifact is unchanged; another request under that ID conflicts.
func (s *Store) DeliverSoloSnapshot(ctx context.Context, principal, binding string, selector scopepolicy.Selector, command string, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloSnapshotReceipt) error) error {
	if s == nil || current == nil || admit == nil || publish == nil || domain.ValidateSoloID(command) != nil || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) {
		return domain.Invalid("invalid snapshot admission")
	}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil || cfg.artifacts == "" {
		return soloSnapshotUnavailable("needs the private artifact directory of the serving process")
	}
	lock := soloSnapshotLock(s.identity)
	lock.Lock()
	defer lock.Unlock()
	return soloStorageBackpressure(s.deliverSoloSnapshot(ctx, cfg.artifacts, principal, binding, selector, command, current, admit, publish))
}

func (s *Store) deliverSoloSnapshot(ctx context.Context, root, principal, binding string, selector scopepolicy.Selector, command string, current func(context.Context, string) error, admit scopepolicy.Admission, publish func(context.Context, domain.SoloSnapshotReceipt) error) error {
	digest, err := soloSnapshotRequestDigest(selector, command)
	if err != nil {
		return err
	}
	recordPath := soloSnapshotRecordPath(root, command)
	record, found, err := readSoloSnapshotRecord(recordPath)
	if err != nil {
		return err
	}
	if found {
		if record.CommandID != command || record.RequestDigest != digest || record.CoreID != s.identity || record.Principal != principal || record.Binding != binding || record.Project != selector.CurrentProject || record.Receipt.CommandID != command {
			return domain.Fail("conflict", "snapshot command identity changed")
		}
		// A replay re-proves current authority before it discloses anything.
		if err = s.soloSnapshotAuthority(ctx, principal, binding, selector, current); err != nil {
			return err
		}
		// A mint killed while recording leaves its record stage; the replay it
		// is repeated by must not leave that for a later mint to find.
		soloSnapshotSweepStages(root, soloSnapshotStages)
		path, err := SoloSnapshotArtifactPath(root, record.Receipt.ArtifactID)
		if err != nil {
			return err
		}
		if _, err = soloIntegrityArtifactVerify(ctx, path, record.Receipt.Snapshot.Bytes, record.Receipt.Snapshot.SHA256); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return s.soloSnapshotMissing(root, record)
			}
			if soloIntegrityArtifactConflicted(err) {
				return soloSnapshotUnavailable("artifact of this command no longer holds its recorded bytes")
			}
			return err
		}
		if err = current(ctx, principal); err != nil {
			return err
		}
		return publish(ctx, record.Receipt)
	}
	artifact, err := newIntakeID()
	if err != nil {
		return err
	}
	path, err := SoloSnapshotArtifactPath(root, artifact)
	if err != nil {
		return err
	}
	facts, err := s.mintSoloSnapshot(ctx, principal, binding, selector, path, current, admit)
	if err != nil {
		return err
	}
	receipt := domain.SoloSnapshotReceipt{Version: domain.SoloSnapshotReceiptVersion, CommandID: command, ArtifactID: artifact, CreatedAt: time.Now().UTC().UnixMicro(), ContentProof: domain.SoloSnapshotContentProofNotRun, Checked: append([]string(nil), soloSnapshotChecked...), Snapshot: facts}
	record = soloSnapshotRecord{Version: soloSnapshotRecordVersion, CommandID: command, RequestDigest: digest, CoreID: s.identity, Principal: principal, Binding: binding, Project: selector.CurrentProject, Receipt: receipt}
	if err = admitAuthorization(ctx, admit, record); err != nil {
		return errors.Join(err, soloSnapshotRemove(path, facts))
	}
	if err = writeSoloSnapshotRecord(recordPath, record); err != nil {
		return errors.Join(err, soloSnapshotRemove(path, facts))
	}
	// Only a recorded mint ages older artifacts out; what was removed is
	// published with this delivery, not recorded.
	if removed := s.soloSnapshotRetain(ctx, root); len(removed) > 0 {
		receipt.RetentionRemoved = removed
	}
	s.soloSnapshotSweepOrphans(ctx, root)
	if err = current(ctx, principal); err != nil {
		return err
	}
	return publish(ctx, receipt)
}

// soloSnapshotAuthority re-proves the owner and its project authority in a
// short read transaction, as a replay or status read must.
func (s *Store) soloSnapshotAuthority(ctx context.Context, principal, binding string, selector scopepolicy.Selector, current func(context.Context, string) error) (err error) {
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	g, err := s.beginLeaseReadTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	_, _, _, _, err = s.correctAuthority(ctx, g.tx, soloIntakeAdmission{principal: principal, binding: binding, selector: selector}, nil, 0)
	return err
}

// soloSnapshotReceiptDigest is the digest command.status reports for a
// snapshot command's single step: the SHA-256 of its receipt JSON.
func soloSnapshotReceiptDigest(r domain.SoloSnapshotReceipt) (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return soloDigest(raw), nil
}

// PublishSoloSnapshotCopy publishes the private copy at source, of exactly
// size bytes and digest sha, at destination without replacing anything: a
// hard link on the same volume, otherwise a private staged copy beside
// destination that is verified before its no-replace link. The bytes at
// destination are verified again before this returns.
func PublishSoloSnapshotCopy(ctx context.Context, source, destination string, size int64, sha string) error {
	if !filepath.IsAbs(source) || !filepath.IsAbs(destination) || size <= 0 || size > soloSnapshotLimit || !validSHA256(sha) {
		return domain.Invalid("invalid snapshot publication")
	}
	if _, err := soloIntegrityArtifactVerify(ctx, source, size, sha); err != nil {
		return errors.Join(domain.Fail("conflict", "the minted snapshot differs from its receipt"), err)
	}
	if _, err := os.Lstat(destination); err == nil {
		return domain.Fail("conflict", "snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Link(source, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return domain.Fail("conflict", "snapshot destination already exists")
		}
		if err = soloSnapshotCopyFile(ctx, source, destination, size, sha); err != nil {
			return err
		}
	}
	if _, err := soloIntegrityArtifactVerify(ctx, destination, size, sha); err != nil {
		return errors.Join(domain.Fail("storage_error", "the published snapshot differs from its receipt"), err)
	}
	return nil
}

func soloSnapshotCopyFile(ctx context.Context, source, destination string, size int64, sha string) error {
	stage, err := newSoloSnapshotStage(filepath.Dir(destination), soloSnapshotStages)
	if err != nil {
		return err
	}
	defer stage.close()
	staged := stage.file("snapshot.db")
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, size+1))
	err = errors.Join(err, out.Sync(), out.Close(), ctx.Err())
	if err != nil {
		if soloStorageFull(err) {
			return errors.Join(domain.Fail("backpressure", "storage is full: publishing a snapshot needs free space of its size"), err)
		}
		return err
	}
	if err = secureSnapshotFile(staged); err != nil {
		return err
	}
	if _, err = soloIntegrityArtifactVerify(ctx, staged, size, sha); err != nil {
		return err
	}
	return publishSnapshotNoReplace(staged, destination)
}

// RemoveSoloSnapshotCopy removes a copy this process published or minted,
// only while it still holds exactly the recorded bytes.
func RemoveSoloSnapshotCopy(path string, size int64, sha string) error {
	return soloSnapshotRemove(path, domain.SoloSnapshotFacts{Bytes: size, SHA256: sha})
}

// ValidateSoloRestored checks a published restored store before it is
// reported: SQLite integrity and foreign keys, FTS content against its index,
// durable vectors against their generation, and each generation's model
// identity against the installed package's pinned model. The FTS check runs
// in a transaction that is rolled back.
func (s *Store) ValidateSoloRestored(ctx context.Context) (validation domain.SoloRestoreValidation, err error) {
	var integrity string
	if err = s.db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&integrity); err != nil || integrity != "ok" {
		return validation, errors.Join(domain.Fail("integrity_failure", "the restored store failed sqlite_integrity"), err)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return validation, err
	}
	defer conn.Close()
	if bad, e := soloSnapshotAny(ctx, conn, `PRAGMA foreign_key_check`); e != nil || bad {
		return validation, errors.Join(domain.Fail("integrity_failure", "the restored store failed foreign_keys"), e)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return validation, err
	}
	defer tx.Rollback()
	return soloRestoreStagedValidation(ctx, tx)
}
