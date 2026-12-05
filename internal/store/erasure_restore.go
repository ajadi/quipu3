package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

const erasureRestoreMaxBytes int64 = 1 << 30
const erasureRestoreMaxReceipts = 4096

// Private composition boundary. Head is supplied by trusted recovery evidence,
// not inferred from the file being restored. Unknown publishes only quarantine.
type erasureRestoreRequest struct {
	Snapshot, Destination, CoreID, SnapshotSHA256 string
	SnapshotCutoff                                int64
	Journal                                       string
	Head                                          erasureJournalHead
	Unknown                                       bool
}

type erasureRestoreResult struct {
	Store                             *Store
	AuditID, Destination, Disposition string
	Head                              erasureJournalHead
}

type erasureRestoreEntry struct {
	Envelope            erasureRetainedEnvelope
	Raw, Previous, Hash string
}

func erasureRestoreUnavailable() error {
	return domain.Fail("not_available", "restore evidence is missing or inconsistent")
}

// This durable check also protects internal handles: a new configuration or
// receipt cannot erase uncertainty about a lost, later deletion history.
func erasureRestoreAvailable(ctx context.Context, q epochQuerier) error {
	var version int
	if err := q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version < 54 {
		return authorizationContextError(ctx)
	}
	var unknown bool
	if err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT disposition='unknown' FROM erasure_restore_audits ORDER BY ordinal DESC LIMIT 1),0)`).Scan(&unknown); err != nil {
		return err
	}
	if unknown {
		return erasureRestoreUnavailable()
	}
	return authorizationContextError(ctx)
}

func erasureRestorePath(path string, existing bool) (string, error) {
	if path == "" {
		return "", erasureRestoreUnavailable()
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", erasureRestoreUnavailable()
	}
	for p := abs; ; p = filepath.Dir(p) {
		info, statErr := os.Lstat(p)
		if statErr != nil {
			if p != abs || existing || !errors.Is(statErr, os.ErrNotExist) {
				return "", erasureRestoreUnavailable()
			}
		} else {
			if info.Mode()&os.ModeSymlink != 0 || (p == abs && existing && (!info.Mode().IsRegular() || info.Size() > erasureRestoreMaxBytes)) || (p == abs && !existing) {
				return "", erasureRestoreUnavailable()
			}
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(abs + suffix); !errors.Is(err, os.ErrNotExist) {
			return "", erasureRestoreUnavailable()
		}
	}
	return abs, nil
}

func erasureRestoreCopy(ctx context.Context, source string, out io.Writer) (string, error) {
	in, err := os.Open(source)
	if err != nil {
		return "", erasureRestoreUnavailable()
	}
	defer in.Close()
	h := sha256.New()
	w := io.MultiWriter(out, h)
	buf := make([]byte, 65536)
	var total int64
	for {
		if err = authorizationContextError(ctx); err != nil {
			return "", err
		}
		n, readErr := in.Read(buf)
		total += int64(n)
		if total > erasureRestoreMaxBytes {
			return "", erasureBound()
		}
		if n > 0 {
			if _, err = w.Write(buf[:n]); err != nil {
				return "", erasureRestoreUnavailable()
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", erasureRestoreUnavailable()
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func erasureRestoreReadSnapshot(ctx context.Context, path string, request erasureRestoreRequest) (int, error) {
	db, err := sql.Open("sqlite3", sqliteReadOnlyURI(path)+"&immutable=1")
	if err != nil {
		return 0, erasureRestoreUnavailable()
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return 0, erasureRestoreUnavailable()
	}
	defer conn.Close()
	var version, application int
	var integrity, identity string
	if conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version) != nil || version < 53 || version > len(migrations) ||
		conn.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&application) != nil || application != ApplicationID ||
		verifyLedger(ctx, conn, migrations[:version]) != nil ||
		conn.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&integrity) != nil || integrity != "ok" ||
		conn.QueryRowContext(ctx, `SELECT core_id FROM core_metadata WHERE singleton=1`).Scan(&identity) != nil || identity != request.CoreID {
		return 0, erasureRestoreUnavailable()
	}
	var cutoff int64
	query := `SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts`
	if version >= 54 {
		query = `SELECT MAX((SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts),(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history))`
	}
	if conn.QueryRowContext(ctx, query).Scan(&cutoff) != nil || cutoff != request.SnapshotCutoff {
		return 0, erasureRestoreUnavailable()
	}
	rows, err := conn.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return 0, erasureRestoreUnavailable()
	}
	bad := rows.Next()
	err = errors.Join(rows.Err(), rows.Close())
	if bad || err != nil {
		return 0, erasureRestoreUnavailable()
	}
	return version, authorizationContextError(ctx)
}

func erasureRestoreReadJournal(ctx context.Context, path string, expected erasureJournalHead) ([]erasureRestoreEntry, error) {
	db, err := sql.Open("sqlite3", sqliteReadOnlyURI(path))
	if err != nil {
		return nil, erasureRestoreUnavailable()
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, erasureRestoreUnavailable()
	}
	defer tx.Rollback()
	var count int64
	if tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM erasure_journal_receipts`).Scan(&count) != nil || count > erasureRestoreMaxReceipts {
		return nil, erasureBound()
	}
	head, err := erasureJournalReadRecoveryHead(ctx, tx, expected.CoreID)
	if err != nil {
		return nil, err
	}
	if head != expected {
		return nil, erasureRestoreUnavailable()
	}
	return erasureRestoreReadEntries(ctx, tx, "erasure_journal_receipts", head.CoreID)
}

// Table is selected internally; no caller-provided SQL identifier is accepted.
func erasureRestoreReadEntries(ctx context.Context, q erasureJournalQuerier, table, core string) ([]erasureRestoreEntry, error) {
	if table != "erasure_journal_receipts" && table != "erasure_restore_history" {
		return nil, erasureRestoreUnavailable()
	}
	rows, err := q.QueryContext(ctx, `SELECT sequence,receipt_id,envelope,previous_hash,entry_hash FROM `+table+` ORDER BY sequence LIMIT ?`, erasureRestoreMaxReceipts+1)
	if err != nil {
		return nil, erasureRestoreUnavailable()
	}
	defer rows.Close()
	entries := []erasureRestoreEntry{}
	previous := erasureJournalZero
	for rows.Next() {
		var sequence int64
		var id string
		var entry erasureRestoreEntry
		if err = authorizationContextError(ctx); err != nil {
			return nil, err
		}
		if len(entries) >= erasureRestoreMaxReceipts || rows.Scan(&sequence, &id, &entry.Raw, &entry.Previous, &entry.Hash) != nil {
			return nil, erasureRestoreUnavailable()
		}
		entry.Envelope, err = erasureRestoreDecodeEnvelope(entry.Raw)
		if err != nil {
			return nil, err
		}
		if sequence != int64(len(entries)+1) || entry.Envelope.Receipt.Sequence != sequence || entry.Envelope.Receipt.ReceiptID != id ||
			entry.Envelope.Receipt.CoreID != core || entry.Previous != previous || entry.Hash != erasureJournalDigest(previous, entry.Raw) {
			return nil, erasureRestoreUnavailable()
		}
		entries = append(entries, entry)
		previous = entry.Hash
	}
	return entries, errors.Join(rows.Err(), rows.Close())
}

func restoreErasure(parent context.Context, principal string, request erasureRestoreRequest, owner erasureOwner, admit scopepolicy.Admission, lockRoot string) (result erasureRestoreResult, retErr error) {
	return restoreErasureStaged(parent, principal, request, owner, admit, lockRoot, nil, nil)
}

// seal writes the immutable recovery receipt inside the quarantine transaction.
// A borrowed owner is permitted only for an unknown, same-Core recovery copy.
type erasureRestoreStageSeal func(context.Context, *Store, *sql.Tx, string, erasureJournalHead) error

func restoreErasureStaged(parent context.Context, principal string, request erasureRestoreRequest, owner erasureOwner, admit scopepolicy.Admission, lockRoot string, borrowed *Store, seal erasureRestoreStageSeal) (result erasureRestoreResult, retErr error) {
	registerVec.Do(vec.Auto)
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	defer func() {
		if err := authorizationContextError(ctx); err != nil {
			retErr = err
		}
		if retErr != nil {
			if result.Store != nil {
				result.Store.Close()
			}
			result = erasureRestoreResult{}
		}
	}()
	hasJournal := request.Journal != ""
	if owner == nil || admit == nil || !scopepolicy.Text(principal) || len(principal) > 256 || domain.ValidateID(request.CoreID) != nil ||
		!validSHA256(request.SnapshotSHA256) || request.SnapshotCutoff < 0 ||
		(hasJournal && (request.Head.CoreID != request.CoreID || request.Head.Sequence < request.SnapshotCutoff || request.Head.Sequence > erasureRestoreMaxReceipts || !validSHA256(request.Head.Hash))) ||
		(!hasJournal && (!request.Unknown || request.Head != (erasureJournalHead{}))) {
		return result, erasureRestoreUnavailable()
	}
	current := func() error {
		if err := authorizationContextError(ctx); err != nil {
			return err
		}
		return owner(ctx, principal)
	}
	if err := current(); err != nil {
		return result, err
	}
	if err := admitAuthorization(ctx, admit, struct {
		Actor   string
		Restore erasureRestoreRequest
	}{principal, request}); err != nil {
		return result, err
	}
	source, err := erasureRestorePath(request.Snapshot, true)
	if err != nil {
		return result, err
	}
	destination, err := erasureRestorePath(request.Destination, false)
	if err != nil {
		return result, err
	}
	digest, err := erasureRestoreCopy(ctx, source, io.Discard)
	if err != nil || digest != request.SnapshotSHA256 {
		return result, erasureRestoreUnavailable()
	}
	version, err := erasureRestoreReadSnapshot(ctx, source, request)
	if err != nil {
		return result, err
	}
	var entries []erasureRestoreEntry
	if hasJournal {
		journal, pathErr := erasureRestorePath(request.Journal, true)
		if pathErr != nil {
			return result, pathErr
		}
		entries, err = erasureRestoreReadJournal(ctx, journal, request.Head)
		if err != nil {
			return result, err
		}
	}
	// The core id names the stage directories below; validate it before any
	// lock or path uses it.
	if len(request.CoreID) != 36 || strings.Trim(request.CoreID, "0123456789abcdefABCDEF-") != "" {
		return result, erasureRestoreUnavailable()
	}
	if lockRoot == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return result, erasureRestoreUnavailable()
		}
		lockRoot = filepath.Join(home, ".quipu3", "owners")
	}
	var lock *ownerLock
	if borrowed != nil {
		borrowedOwner := borrowed.owner
		if !request.Unknown || borrowed.identity != request.CoreID || borrowedOwner == nil || borrowedOwner.file == nil {
			return result, erasureRestoreUnavailable()
		}
		var record ownerRecord
		buf := make([]byte, 4096)
		n, readErr := borrowedOwner.file.ReadAt(buf, 0)
		if readErr != nil && !errors.Is(readErr, io.EOF) || n == len(buf) || json.Unmarshal(buf[:n], &record) != nil || record.CoreID != request.CoreID || record.Principal != principal || record.PID != os.Getpid() {
			return result, erasureRestoreUnavailable()
		}
	} else {
		lock, err = acquireOwnerLock(lockRoot, request.CoreID, principal)
		if err != nil {
			return result, err
		}
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	if err = current(); err != nil {
		return result, err
	}
	// A killed restore cannot run its deferred cleanup. Its stage is named for
	// this core, and the exclusive owner lock held here proves no other process
	// restores this core. Within this process a per-core mutex, held for the
	// stage's whole lifetime, keeps a concurrent same-core restore from
	// sweeping a live stage. Stale stages of this core are removed first.
	stagePrefix := ".quipu-restore-" + request.CoreID + "-"
	stageLock, _ := erasureRestoreStageLocks.LoadOrStore(request.CoreID, &sync.Mutex{})
	stageLock.(*sync.Mutex).Lock()
	defer stageLock.(*sync.Mutex).Unlock()
	erasureRestoreSweepStages(filepath.Dir(destination), stagePrefix)
	stage, err := os.MkdirTemp(filepath.Dir(destination), stagePrefix)
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	defer os.RemoveAll(stage)
	if err = secureSnapshotDirectory(stage); err != nil {
		return result, erasureRestoreUnavailable()
	}
	staged := filepath.Join(stage, "restore.db")
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	digest, err = erasureRestoreCopy(ctx, source, out)
	err = errors.Join(err, out.Sync(), out.Close())
	if err != nil || digest != request.SnapshotSHA256 {
		return result, erasureRestoreUnavailable()
	}
	if err = secureSnapshotFile(staged); err != nil {
		return result, erasureRestoreUnavailable()
	}
	if _, err = erasureRestoreReadSnapshot(ctx, staged, request); err != nil {
		return result, err
	}
	// The immutable input is the retained pre-upgrade copy. Normal Open/upgrade
	// still takes its ordinary backup; this maintenance copy alone applies 054.
	if version == 53 {
		db, openErr := sql.Open("sqlite3", sqliteFileURI(staged, url.Values{"_foreign_keys": {"on"}, "_busy_timeout": {"5000"}, "mode": {"rw"}}))
		if openErr != nil {
			return result, erasureRestoreUnavailable()
		}
		conn, connErr := db.Conn(ctx)
		if connErr == nil {
			_, connErr = applyMigrationRange(ctx, conn, 53, 54, migrations[53:54])
			connErr = errors.Join(connErr, conn.Close())
		}
		err = errors.Join(connErr, db.Close())
		if err != nil {
			return result, erasureRestoreUnavailable()
		}
	}
	s, err := openStore(ctx, staged, false)
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	audit, head, err := s.erasureRestoreReconcileStaged(ctx, principal, request, entries, current, admit, seal)
	if err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if _, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return result, erasureRestoreUnavailable()
	}
	if err = s.Close(); err != nil {
		return result, erasureRestoreUnavailable()
	}
	s = nil
	file, err := os.OpenFile(staged, os.O_RDWR, 0)
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	err = errors.Join(file.Sync(), file.Close())
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	if err = knowledgeFault("erasure_restore_before_publish"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = publishErasureJournal(staged, destination); err != nil {
		return result, err
	}
	if err = knowledgeFault("erasure_restore_after_publish"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	result = erasureRestoreResult{AuditID: audit, Destination: destination, Disposition: "unknown", Head: head}
	if request.Unknown {
		return result, nil
	}
	s, err = openStore(ctx, destination, false)
	if err != nil {
		return result, erasureRestoreUnavailable()
	}
	s.owner, lock = lock, nil
	result.Store, result.Disposition, s = s, "verified", nil
	return result, nil
}

func (s *Store) erasureRestoreReconcile(ctx context.Context, principal string, request erasureRestoreRequest, entries []erasureRestoreEntry, current func() error, admit scopepolicy.Admission) (string, erasureJournalHead, error) {
	return s.erasureRestoreReconcileStaged(ctx, principal, request, entries, current, admit, nil)
}

func (s *Store) erasureRestoreReconcileStaged(ctx context.Context, principal string, request erasureRestoreRequest, entries []erasureRestoreEntry, current func() error, admit scopepolicy.Admission, seal erasureRestoreStageSeal) (string, erasureJournalHead, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", erasureJournalHead{}, erasureRestoreUnavailable()
	}
	defer tx.Rollback()
	imported, err := erasureRestoreReadEntries(ctx, tx, "erasure_restore_history", request.CoreID)
	if err != nil {
		return "", erasureJournalHead{}, err
	}
	// Missing completeness does not authorize skipping independently known
	// erasures. Only an absent journal uses the snapshot's imported prefix.
	if request.Journal == "" {
		entries = imported
	} else {
		if len(imported) > len(entries) {
			return "", erasureJournalHead{}, erasureRestoreUnavailable()
		}
		for i := range imported {
			if imported[i].Raw != entries[i].Raw || imported[i].Hash != entries[i].Hash {
				return "", erasureJournalHead{}, erasureRestoreUnavailable()
			}
		}
		if err = erasureRestoreVerifyCanonical(ctx, tx, entries, request); err != nil {
			return "", erasureJournalHead{}, err
		}
	}
	audit, err := newIntakeID()
	if err != nil {
		return "", erasureJournalHead{}, err
	}
	for i := range entries {
		entry := entries[i]
		if i < len(imported) {
			if err = erasureRestoreVerifyRoots(ctx, tx, entry); err != nil {
				return "", erasureJournalHead{}, err
			}
			continue
		}
		if err = current(); err != nil {
			return "", erasureJournalHead{}, err
		}
		if err = admitAuthorization(ctx, admit, entry.Envelope); err != nil {
			return "", erasureJournalHead{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_restore_history VALUES(?,?,?,?,?,?,?)`, entry.Envelope.Receipt.Sequence, entry.Envelope.Receipt.ReceiptID, request.CoreID, entry.Raw, entry.Previous, entry.Hash, audit); err != nil {
			return "", erasureJournalHead{}, erasureRestoreUnavailable()
		}
		for _, target := range entry.Envelope.Receipt.Targets {
			if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_restore_roots VALUES(?,?,?,?)`, target.Kind, target.ID, target.ExpectedRevision, entry.Envelope.Receipt.Sequence); err != nil {
				return "", erasureJournalHead{}, erasureRestoreUnavailable()
			}
		}
		if err = s.erasureRestoreSeal(ctx, tx, principal, entry, request.SnapshotSHA256, audit, current, admit); err != nil {
			return "", erasureJournalHead{}, err
		}
	}
	// A new verified audit is the only recovery from quarantine. Its imported
	// history and local receipt prefix have been verified before this transition.
	var grantCount, activeGrants, overflowGrants int64
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(revoked_at IS NULL),0),COALESCE(SUM(revoked_at IS NULL AND revision=?),0) FROM client_grants`, int64(math.MaxInt64)).Scan(&grantCount, &activeGrants, &overflowGrants); err != nil {
		return "", erasureJournalHead{}, erasureRestoreUnavailable()
	}
	if grantCount > erasureRestoreMaxReceipts || overflowGrants != 0 {
		return "", erasureJournalHead{}, erasureBound()
	}
	snapshot, revision, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil || revision == math.MaxInt64 {
		return "", erasureJournalHead{}, erasureRestoreUnavailable()
	}
	policy := snapshot.Policy
	for i := range policy.Bindings {
		b := &policy.Bindings[i]
		if b.Resolution != "ambiguous" || b.UserScope != "" {
			if b.Revision == math.MaxInt64 {
				return "", erasureJournalHead{}, erasureBound()
			}
			b.Revision++
			b.Resolution = "ambiguous"
			b.UserScope = ""
		}
	}
	for i := range policy.Grants {
		g := &policy.Grants[i]
		if g.Active {
			if g.Revision == math.MaxInt64 {
				return "", erasureJournalHead{}, erasureBound()
			}
			g.Revision++
			g.Active = false
		}
	}
	for i := range policy.Promotions {
		p := &policy.Promotions[i]
		if p.Active {
			if p.Revision == math.MaxInt64 {
				return "", erasureJournalHead{}, erasureBound()
			}
			p.Revision++
			p.Active = false
		}
	}
	if err = policy.Validate(snapshot.Scopes); err != nil {
		return "", erasureJournalHead{}, erasureRestoreUnavailable()
	}
	raw, err := json.Marshal(policy)
	if err != nil || len(raw) > 65536 {
		return "", erasureJournalHead{}, erasureBound()
	}
	var ordinal int64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(ordinal),0)+1 FROM erasure_restore_audits`).Scan(&ordinal); err != nil || ordinal < 1 {
		return "", erasureJournalHead{}, erasureRestoreUnavailable()
	}
	head := erasureJournalHead{CoreID: request.CoreID, Hash: erasureJournalZero}
	if len(entries) > 0 {
		head.Sequence = int64(len(entries))
		head.Hash = entries[len(entries)-1].Hash
	}
	disposition := "verified"
	if request.Unknown {
		disposition = "unknown"
	}
	now := knowledgeNow().UnixMicro()
	if now < 1 {
		return "", head, erasureRestoreUnavailable()
	}
	candidate := struct {
		AuditID, SnapshotSHA256, Actor, Disposition string
		SnapshotCutoff                              int64
		Head                                        erasureJournalHead
		Policy                                      scopepolicy.Configuration
		AuthorizationRevision, RestoredAt           int64
		ClientGrantsRevoked                         int64
	}{audit, request.SnapshotSHA256, principal, disposition, request.SnapshotCutoff, head, policy, revision + 1, now, activeGrants}
	if err = current(); err != nil {
		return "", head, err
	}
	if err = admitAuthorization(ctx, admit, candidate); err != nil {
		return "", head, err
	}
	if err = current(); err != nil {
		return "", head, err
	}
	// No independent client revocation journal exists. Reset copied credentials
	// even in quarantine, preserving their immutable history and issued fields.
	if _, err = tx.ExecContext(ctx, `INSERT INTO client_grant_events(grant_id,revision,kind,actor,occurred_at) SELECT grant_id,revision+1,'revoked',?,MAX(issued_at,?) FROM client_grants WHERE revoked_at IS NULL`, principal, now); err != nil {
		return "", head, erasureRestoreUnavailable()
	}
	reset, err := tx.ExecContext(ctx, `UPDATE client_grants SET revision=revision+1,revoked_at=MAX(issued_at,?) WHERE revoked_at IS NULL`, now)
	if err != nil {
		return "", head, erasureRestoreUnavailable()
	}
	if count, countErr := reset.RowsAffected(); countErr != nil || count != activeGrants {
		return "", head, erasureRestoreUnavailable()
	}
	if _, err = tx.ExecContext(ctx, `UPDATE authorization_config SET revision=revision+1,configuration=?,actor=?,reason='guarded restore',changed_at=? WHERE singleton=1 AND revision=?`, string(raw), principal, now, revision); err != nil {
		return "", head, erasureRestoreUnavailable()
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_restore_audits VALUES(?,?,?,?,?,?,?,?,?,?,?)`, ordinal, audit, request.CoreID, request.SnapshotSHA256, request.SnapshotCutoff, head.Sequence, head.Hash, disposition, principal, revision+1, now); err != nil {
		return "", head, erasureRestoreUnavailable()
	}
	if seal != nil {
		if err = seal(ctx, s, tx, audit, head); err != nil {
			return "", head, err
		}
	}
	if err = knowledgeFault("erasure_restore_before_commit"); err != nil {
		return "", head, err
	}
	if err = current(); err != nil {
		return "", head, err
	}
	if err = tx.Commit(); err != nil {
		return "", head, erasureRestoreUnavailable()
	}
	return audit, head, nil
}

func erasureRestoreVerifyRoots(ctx context.Context, tx *sql.Tx, entry erasureRestoreEntry) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM erasure_restore_roots WHERE history_sequence=?`, entry.Envelope.Receipt.Sequence).Scan(&count); err != nil || count != len(entry.Envelope.Receipt.Targets) {
		return erasureRestoreUnavailable()
	}
	for _, target := range entry.Envelope.Receipt.Targets {
		var rev, sequence int64
		if err := tx.QueryRowContext(ctx, `SELECT expected_revision,history_sequence FROM erasure_restore_roots WHERE target_kind=? AND target_id=?`, target.Kind, target.ID).Scan(&rev, &sequence); err != nil || rev != target.ExpectedRevision || sequence != entry.Envelope.Receipt.Sequence {
			return erasureRestoreUnavailable()
		}
	}
	return nil
}

func erasureRestoreVerifyCanonical(ctx context.Context, tx *sql.Tx, entries []erasureRestoreEntry, request erasureRestoreRequest) error {
	// Check even entries absent from the snapshot; a local mapping is not a trusted issuer.
	for _, entry := range entries {
		if _, err := erasureRestoreDecodeEnvelope(entry.Raw); err != nil {
			return err
		}
	}
	type canonicalIdentity struct {
		sequence               int64
		id, principal, command string
	}
	var rows []canonicalIdentity
	err := erasureRows(ctx, tx, `SELECT sequence,receipt_id,principal,command_id FROM erasure_receipts ORDER BY sequence`, erasureRestoreMaxReceipts, func(row *sql.Rows) error {
		var identity canonicalIdentity
		if err := row.Scan(&identity.sequence, &identity.id, &identity.principal, &identity.command); err != nil {
			return err
		}
		rows = append(rows, identity)
		return nil
	})
	if err != nil {
		return erasureRestoreUnavailable()
	}
	for _, row := range rows {
		sequence, id, principal, command := row.sequence, row.id, row.principal, row.command
		if sequence < 1 || sequence > int64(len(entries)) {
			return erasureRestoreUnavailable()
		}
		receipt, fingerprint, err := erasureReceiptRead(ctx, tx, principal, command)
		if err != nil || receipt == nil {
			return erasureRestoreUnavailable()
		}
		raw, err := json.Marshal(erasureRetainedEnvelope{principal, fingerprint, *receipt})
		entry := entries[sequence-1]
		if err == nil && string(raw) == entry.Raw {
			continue
		}
		var mapped bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_restore_closures c JOIN erasure_restore_history h ON h.sequence=c.history_sequence JOIN erasure_restore_audits a ON a.audit_id=c.audit_id WHERE c.history_sequence=? AND c.receipt_id=? AND c.command_id=? AND c.original_hash=? AND h.envelope=? AND c.snapshot_sha256=a.snapshot_sha256 AND a.core_id=?)`, sequence, id, command, entry.Hash, entry.Raw, request.CoreID).Scan(&mapped) != nil || !mapped {
			return erasureRestoreUnavailable()
		}
	}
	return authorizationContextError(ctx)
}

func (s *Store) erasureRestoreSeal(ctx context.Context, tx *sql.Tx, principal string, entry erasureRestoreEntry, snapshotHash, audit string, current func() error, admit scopepolicy.Admission) error {
	r := entry.Envelope.Receipt
	var canonical bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts WHERE sequence=?)`, r.Sequence).Scan(&canonical); err != nil {
		return erasureRestoreUnavailable()
	}
	if canonical {
		return nil
	} // The exact original or retained local mapping was verified.
	targets := []domain.ErasureTarget{}
	for _, target := range r.Targets {
		var revision int64
		var sealed bool
		query := `SELECT revision,EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=atoms.id) FROM atoms WHERE id=?`
		if target.Kind == "source_root" {
			query = `SELECT current_version,EXISTS(SELECT 1 FROM erasure_source_roots WHERE assertion_id=assertions.assertion_id) FROM assertions WHERE assertion_id=?`
		} else if target.Kind == "working_context" {
			query = `SELECT head_revision,EXISTS(SELECT 1 FROM erasure_working_context_roots WHERE context_id=r.context_id) FROM working_context_records r WHERE context_id=?`
		} else if target.Kind == "procedure" {
			query = `SELECT head_revision,EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=r.candidate_id) FROM procedure_records r WHERE candidate_id=?`
		}
		err := tx.QueryRowContext(ctx, query, target.ID).Scan(&revision, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			if target.Kind == "source_root" {
				var broken bool
				if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=?) OR EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=?)`, target.ID, target.ID).Scan(&broken) != nil || broken {
					return erasureRestoreUnavailable()
				}
			}
			continue
		}
		if err != nil || sealed || revision < 1 || revision > target.ExpectedRevision {
			return erasureRestoreUnavailable()
		}
		target.ExpectedRevision = revision
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil
	} // The imported typed fences still deny these absent identities.
	snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil {
		return erasureRestoreUnavailable()
	}
	command, err := newIntakeID()
	if err != nil {
		return err
	}
	request := domain.ErasureRequest{Version: 1, CommandID: command, PolicyID: r.PolicyID, PolicyVersion: 1, Targets: targets}
	request, err = domain.NormalizeErasure(request)
	if err != nil {
		return err
	}
	// Recovery is authorized by the live exclusive owner, not by a selector or
	// copied grants. Bind this local command to the verified original history and
	// this snapshot's audit instead of inventing ordinary client authority.
	intent, err := json.Marshal(struct {
		Principal      string                `json:"principal"`
		Operation      string                `json:"operation"`
		OriginalHash   string                `json:"original_hash"`
		SnapshotSHA256 string                `json:"snapshot_sha256"`
		AuditID        string                `json:"audit_id"`
		Request        domain.ErasureRequest `json:"request"`
	}{principal, "guarded_restore_closure", entry.Hash, snapshotHash, audit, request})
	if err != nil || len(intent) > domain.ErasureMaxRequestBytes {
		return erasureBound()
	}
	fingerprint := knowledgeHash(intent)
	p := &erasureSeeds{request: request, intent: intent, fingerprint: fingerprint, snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	for _, target := range targets {
		if target.Kind == "source_root" {
			err = p.source(ctx, tx, target)
		} else if target.Kind == "working_context" {
			_, err = p.workingContextObject(ctx, tx, target.ID, target.ExpectedRevision)
		} else if target.Kind == "procedure" {
			_, err = p.procedureObject(ctx, tx, target.ID, target.ExpectedRevision)
		} else {
			err = p.atom(ctx, tx, target)
		}
		if err != nil {
			return err
		}
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return err
	}
	if err = p.validateAuthority(ctx); err != nil {
		return err
	}
	closure, digest, err := p.closure()
	if err != nil {
		return err
	}
	id, err := newIntakeID()
	if err != nil {
		return err
	}
	if snapshot.Epoch == math.MaxInt64 {
		return erasureBound()
	}
	local := domain.ErasureReceipt{Version: 1, CoreID: r.CoreID, ReceiptID: id, Sequence: r.Sequence, CommandID: command, PolicyID: r.PolicyID, PolicyVersion: 1, PolicyEpoch: snapshot.Epoch + 1, Targets: targets, ObjectCount: len(closure.Objects), EdgeCount: len(closure.Edges), ClosureFingerprint: digest, RecordedAt: knowledgeNow()}
	if err = current(); err != nil {
		return err
	}
	if err = admitAuthorization(ctx, admit, struct {
		Original                erasureRetainedEnvelope
		Receipt                 domain.ErasureReceipt
		Closure                 erasureClosure
		Authority               []scopepolicy.Object
		SnapshotSHA256, AuditID string
	}{entry.Envelope, local, closure, p.currentAuthority(), snapshotHash, audit}); err != nil {
		return err
	}
	if err = current(); err != nil {
		return err
	}
	if err = erasurePublish(ctx, tx, principal, fingerprint, local, closure); err != nil {
		return erasureRestoreUnavailable()
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO erasure_restore_closures VALUES(?,?,?,?,?,?)`, r.Sequence, local.ReceiptID, command, entry.Hash, snapshotHash, audit)
	if err != nil {
		return erasureRestoreUnavailable()
	}
	return nil
}

// erasureRestoreStageLocks serializes same-core restore stages in this process.
var erasureRestoreStageLocks sync.Map

// erasureRestoreSweepDead removes the stages of coreID a killed restore left in
// dir. The caller holds the Core's exclusive owner lease, which proves no
// other process restores it; the per-core mutex, held for a stage's whole
// lifetime, keeps this from sweeping a live stage of this process.
func erasureRestoreSweepDead(dir, coreID string) {
	if len(coreID) != 36 || strings.Trim(coreID, "0123456789abcdefABCDEF-") != "" {
		return
	}
	lock, _ := erasureRestoreStageLocks.LoadOrStore(coreID, &sync.Mutex{})
	// A held mutex is a live stage of this process: leave everything, and
	// never wait for it while the caller holds other locks.
	if !lock.(*sync.Mutex).TryLock() {
		return
	}
	defer lock.(*sync.Mutex).Unlock()
	erasureRestoreSweepStages(dir, ".quipu-restore-"+coreID+"-")
}

// erasureRestoreSweepStages removes stage directories a killed restore of the
// same core left in dir. Only real directories with exactly that prefix are
// removed, never a symlink; failures are left for the next restore, since the
// new stage gets its own unique name.
func erasureRestoreSweepStages(dir, prefix string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if info, err := os.Lstat(path); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			_ = os.RemoveAll(path)
		}
	}
}
