package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// Private physical progress is a measurement at acknowledgement, not proof of
// backup expiry or erasure of copies outside this owned store.
type erasurePhysicalGCProgress struct {
	erasurePayloadGCProgress
	FreePages sql.NullInt64
	WALBytes  sql.NullInt64
}

func erasurePhysicalWorkers() []erasureGCWorker {
	return []erasureGCWorker{erasureSourceGCWorker(), erasureAtomGCWorker(), erasureStructuredGCWorker(),
		erasureOperationalGCWorker(), erasureHistoryGCWorker(), erasureRetainedGCWorker(), erasureWorkingContextGCWorker(), erasureProcedureGCWorker(), erasureUsageOutcomeGCWorker(), erasureSoloGCWorker()}
}

// Physical maintenance reserves the exclusive owner and the same connection
// through verification, checkpoint, VACUUM and progress publication. VACUUM's
// native file replacement does not invoke SQLite's ordinary SQL commit hook;
// cancellation is checked independently before/after it and withholds success.
// An interrupted caller recovers from the already committed compact phase.
func (s *Store) erasurePhysicalGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (result erasurePhysicalGCProgress, retErr error) {
	if owner == nil || admit == nil {
		return result, domain.Fail("policy_rejected", "physical cleanup requires trusted owner and admission")
	}
	intent, _, err := knowledgeRequest(principal, selector, "erasure_physical_gc", struct {
		CommandID string `json:"command_id"`
	}{commandID})
	if err != nil || !scopepolicy.Text(commandID) || len(commandID) > 128 {
		return result, domain.Invalid("physical cleanup requires a command identity and explicit selector")
	}
	ctx, cancel := context.WithTimeout(parent, erasureGCTime)
	defer cancel()
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, ctx, expiry, retErr)
		if retErr != nil {
			result = erasurePhysicalGCProgress{}
		}
	}()
	// Delivery configuration is set once and never replaced. Reading it before
	// the authority lock keeps the delivery-then-authority lock order.
	var artifacts string
	if c, e := s.soloIntegrityDeliverySettings(); e == nil {
		artifacts = c.artifacts
	}
	if err = s.erasureLock(ctx); err != nil {
		return result, err
	}
	defer s.authority.Unlock()
	physicalOwner := func(c context.Context) error {
		if s.owner == nil || s.owner.file == nil {
			return domain.Fail("policy_rejected", "physical cleanup requires the exclusive store owner")
		}
		if _, err := s.owner.file.Stat(); err != nil {
			return domain.Fail("policy_rejected", "physical cleanup requires a live store owner")
		}
		return owner(c, principal)
	}
	if err = physicalOwner(ctx); err != nil {
		return result, err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return result, err
	}
	defer func() { retErr = errors.Join(retErr, g.close()) }()
	r, _, err := erasureReceiptRead(ctx, g.tx, principal, commandID)
	if err != nil {
		return result, err
	}
	if r == nil {
		return result, erasureNotFound()
	}
	p, _, err := s.erasureRetrySeeds(ctx, g.tx, principal, selector, *r)
	if err != nil {
		return result, err
	}
	for _, access := range p.access.decisions {
		access.store = s
	}
	expiry = p.access.expires
	work, err := g.arm(expiry)
	if err != nil {
		return result, err
	}
	current := func() error {
		if err := physicalOwner(work); err != nil {
			return err
		}
		return p.access.current(work, g.conn, g)
	}
	if err = current(); err != nil {
		return result, err
	}
	result.ReceiptID = r.ReceiptID
	if err = g.tx.QueryRowContext(work, `SELECT revision,phase,pending_reason,payload_rows_done,payload_bytes_removed,free_pages,wal_bytes
		FROM erasure_gc WHERE receipt_id=?`, r.ReceiptID).Scan(&result.Revision, &result.Phase, &result.PendingReason,
		&result.RowsDone, &result.BytesRemoved, &result.FreePages, &result.WALBytes); err != nil {
		return result, err
	}
	if result.Phase == "complete" || result.Revision > math.MaxInt64-3 {
		return result, erasureNotFound()
	}
	workers := erasurePhysicalWorkers()
	for _, pending := range append([]string{erasureVectorGCPending, erasureFTSGCPending},
		erasureSourceGCPending, erasureAtomGCPending, erasureStructuredGCPending, erasureOperationalGCPending,
		erasureHistoryGCPending, erasureRetainedGCPending, erasureWorkingContextPending, erasureProcedurePending, erasureUsageOutcomePending, erasureSoloGCPending) {
		var incomplete bool
		if err = g.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 `+pending+`)`, r.ReceiptID).Scan(&incomplete); err != nil {
			return result, g.contextError(err)
		}
		if incomplete {
			result.PayloadRowsRemaining++
		}
	}
	if err = admitAuthorization(work, admit, json.RawMessage(intent)); err != nil {
		return result, g.contextError(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	candidate := struct {
		Intent    json.RawMessage       `json:"intent"`
		Receipt   domain.ErasureReceipt `json:"receipt"`
		Authority []scopepolicy.Object  `json:"current_authority"`
	}{intent, *r, p.currentAuthority()}
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return result, g.contextError(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	if result.PayloadRowsRemaining != 0 {
		return result, domain.Fail("policy_rejected", "physical cleanup requires complete payload and index cleanup")
	}
	// Reuse every family's actual-body proof after both admissions. Metadata
	// cursors alone cannot authorize rewriting a still-content-bearing file.
	for _, worker := range workers {
		var incomplete bool
		if err = g.tx.QueryRowContext(work, worker.verify, r.ReceiptID).Scan(&incomplete); err != nil {
			return result, g.contextError(err)
		}
		if incomplete {
			return result, domain.Fail("policy_rejected", "physical cleanup requires verified payload redaction")
		}
		if worker.validate != nil {
			if err = worker.validate(work, g.tx, r.ReceiptID); err != nil {
				return result, g.contextError(err)
			}
		}
	}
	if err = current(); err != nil {
		return result, err
	}
	if result.Phase == "payloads" {
		result.Phase, result.PendingReason = "compact", "budget"
		result.FreePages, result.WALBytes = sql.NullInt64{}, sql.NullInt64{}
		if err = erasurePhysicalPublish(work, g, &result, r.RecordedAt); err != nil {
			return result, err
		}
	}
	if err = g.commit(); err != nil {
		return result, err
	}
	// Leave external readers a short, bounded opportunity to release their
	// snapshots. A pinned reader is reported as busy, never as a truncated WAL.
	if _, err = g.conn.ExecContext(work, `PRAGMA busy_timeout=50`); err != nil {
		return result, g.contextError(err)
	}
	restoreBusyTimeout := func(c context.Context) error {
		_, e := g.conn.ExecContext(c, `PRAGMA busy_timeout=5000`)
		if errors.Is(e, sql.ErrConnDone) {
			return nil
		}
		return e
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer done()
		retErr = errors.Join(retErr, restoreBusyTimeout(cleanup))
	}()
	deleteMode := false
	restoreWAL := func(c context.Context) error {
		if !deleteMode {
			return nil
		}
		var mode string
		if err := g.conn.QueryRowContext(c, `PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
			return err
		}
		if mode != "wal" {
			return domain.Fail("storage_error", "physical cleanup could not restore WAL mode")
		}
		deleteMode = false
		return nil
	}
	defer func() {
		// A rejected progress transaction must end before changing journal mode.
		// Then disarm the ended transaction for journal housekeeping only: an
		// expired request must not veto restoring the store's normal WAL mode.
		// This connection and authority remain reserved through cleanup.
		if deleteMode {
			e := g.tx.Rollback()
			if !errors.Is(e, sql.ErrTxDone) {
				retErr = errors.Join(retErr, e)
				if e != nil {
					return
				}
			}
			if g.slot != nil {
				g.slot.active.CompareAndSwap(g, nil)
			}
		}
		cleanup, done := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer done()
		retErr = errors.Join(retErr, restoreWAL(cleanup))
	}()
	pending := func(cause error) (erasurePhysicalGCProgress, error) {
		reason := erasurePhysicalReason(cause)
		if reason == "" {
			return result, g.contextError(cause)
		}
		if err := current(); err != nil {
			return result, err
		}
		if err := erasurePhysicalMeasure(work, g.conn, s.path, &result); err != nil {
			return result, err
		}
		// Publishing in WAL creates frames, so a durable zero would be false.
		result.WALBytes = sql.NullInt64{}
		result.PendingReason = reason
		if err = erasurePhysicalReopen(work, g); err != nil {
			return result, err
		}
		if err = erasurePhysicalPublish(work, g, &result, r.RecordedAt); err != nil {
			return result, err
		}
		if err = current(); err != nil {
			return result, err
		}
		if err = g.commit(); err != nil {
			return result, err
		}
		if err = restoreWAL(work); err != nil {
			return result, g.contextError(err)
		}
		if err = erasurePhysicalMeasure(work, g.conn, s.path, &result); err != nil {
			return result, err
		}
		if err = restoreBusyTimeout(work); err != nil {
			return result, g.contextError(err)
		}
		if err = g.close(); err != nil {
			return result, err
		}
		if err = physicalOwner(g.parent); err != nil {
			return result, err
		}
		return result, p.access.current(g.parent, s.db, g)
	}
	if err = current(); err != nil {
		return result, err
	}
	var busy, frames, copied int
	if err = g.conn.QueryRowContext(work, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &copied); err != nil {
		return pending(err)
	}
	if busy != 0 {
		return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
	}
	if err = current(); err != nil {
		return result, err
	}
	var mode string
	if err = g.conn.QueryRowContext(work, `PRAGMA journal_mode=DELETE`).Scan(&mode); err != nil {
		return pending(err)
	}
	if mode != "delete" {
		return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
	}
	deleteMode = true
	// Progress writes in DELETE mode do not reintroduce WAL residue. Restore
	// persistent WAL mode even on cancellation; this is storage housekeeping,
	// not a fresh authorized payload write. Reopening also restores WAL mode.
	if err = current(); err != nil {
		return result, err
	}
	if err = knowledgeFault("erasure_physical_before_vacuum"); err != nil {
		return pending(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	if _, err = g.conn.ExecContext(work, `VACUUM`); err != nil {
		return pending(err)
	}
	if err = knowledgeFault("erasure_physical_after_vacuum"); err != nil {
		return pending(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	if _, err = g.conn.ExecContext(work, `PRAGMA shrink_memory`); err != nil {
		return pending(err)
	}
	if err = erasurePhysicalMeasure(work, g.conn, s.path, &result); err != nil {
		return pending(err)
	}
	if result.FreePages.Int64 != 0 || result.WALBytes.Int64 != 0 {
		return pending(domain.Fail("storage_error", "physical cleanup left SQLite residue"))
	}
	// Backups is published only once no retire-due integrity artifact name
	// remains. The hashing sweep runs before this bounded step; here only names
	// are checked, under the authority writer lock that excludes every reader.
	if err = current(); err != nil {
		return result, err
	}
	var due []string
	rows, err := g.conn.QueryContext(work, `SELECT j.artifact_id FROM solo_integrity_jobs j WHERE `+soloIntegrityArtifactRetiredSQL, r.ReceiptID)
	if err != nil {
		return pending(err)
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		due = append(due, id)
	}
	if err = errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return pending(err)
	}
	if len(due) > 0 && artifacts == "" {
		return result, domain.Fail("not_available", "integrity artifact directory is not configured; physical cleanup withheld")
	}
	for _, id := range due {
		n, e := soloIntegrityArtifactNames(artifacts, id)
		if e != nil {
			return result, e
		}
		for _, path := range []string{n.Final, n.Staging} {
			if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
				return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
			}
		}
	}
	// A report image copy holds the same bytes as its artifact. Under the
	// writer lock no report is live, so any remnant name holds backups too.
	if artifacts != "" {
		dir, e := os.Open(artifacts)
		if e != nil {
			return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
		}
		entries, e := dir.ReadDir(soloIntegritySweepEntries + 1)
		if e = errors.Join(e, dir.Close()); (e != nil && !errors.Is(e, io.EOF)) || len(entries) > soloIntegritySweepEntries {
			return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".quipu-report-") {
				return pending(sqlite3.Error{Code: sqlite3.ErrBusy})
			}
		}
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = erasurePhysicalReopen(work, g); err != nil {
		return result, err
	}
	result.Phase, result.PendingReason = "backups", "backup_horizon_unknown"
	if err = erasurePhysicalPublish(work, g, &result, r.RecordedAt); err != nil {
		return result, err
	}
	if err = knowledgeFault("erasure_physical_before_progress_commit"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = g.commit(); err != nil {
		return result, err
	}
	if err = knowledgeFault("erasure_physical_after_progress_commit"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = restoreWAL(work); err != nil {
		return result, g.contextError(err)
	}
	if err = erasurePhysicalMeasure(work, g.conn, s.path, &result); err != nil {
		return result, err
	}
	if result.FreePages.Int64 != 0 || result.WALBytes.Int64 != 0 {
		return result, domain.Fail("storage_error", "physical cleanup acknowledgement has SQLite residue")
	}
	// Store has no resident payload cache. Closing this physical connection
	// releases its page cache and native FTS/vector instances as well as prepared
	// statements; shrink_memory alone cannot promise that all of those are gone.
	err = g.conn.Raw(func(any) error { return driver.ErrBadConn })
	if err != nil && !errors.Is(err, driver.ErrBadConn) {
		return result, err
	}
	if err = g.close(); err != nil {
		return result, err
	}
	if err = physicalOwner(g.parent); err != nil {
		return result, err
	}
	return result, p.access.current(g.parent, s.db, g)
}

// erasurePhysicalReopen begins the next progress transaction on the same
// reserved connection. The driver refuses BeginTx while a commit slot is armed,
// so the slot is released only across BeginTx
// and re-armed before any SQL; the commit hook keeps enforcing this lease. On
// failure g.tx keeps the finished transaction, never nil.
func erasurePhysicalReopen(ctx context.Context, g *leaseTransaction) error {
	if g.closed || g.slot == nil || !g.slot.active.CompareAndSwap(g, nil) {
		return domain.Fail("storage_error", "physical cleanup lost its reserved connection")
	}
	tx, err := g.conn.BeginTx(leaseLifetimeContext(ctx), nil)
	if !g.slot.active.CompareAndSwap(nil, g) {
		if err == nil {
			err = tx.Rollback()
		}
		return errors.Join(err, domain.Fail("storage_error", "physical cleanup lost its reserved connection"))
	}
	if err != nil {
		return g.contextError(err)
	}
	g.tx = tx
	return nil
}

func erasurePhysicalPublish(ctx context.Context, g *leaseTransaction, progress *erasurePhysicalGCProgress, recorded time.Time) error {
	changed, err := g.tx.ExecContext(ctx, `UPDATE erasure_gc SET revision=revision+1,phase=?,free_pages=?,wal_bytes=?,pending_reason=?,
		updated_at=max(updated_at,?) WHERE receipt_id=? AND revision=?`, progress.Phase, progress.FreePages, progress.WALBytes,
		progress.PendingReason, max(knowledgeNow().UnixMicro(), recorded.UnixMicro()), progress.ReceiptID, progress.Revision)
	if err != nil {
		return g.contextError(err)
	}
	rows, err := changed.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return domain.Fail("storage_error", "physical cleanup progress lost its revision")
	}
	progress.Revision++
	return nil
}

func erasurePhysicalMeasure(ctx context.Context, conn *sql.Conn, path string, result *erasurePhysicalGCProgress) error {
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&result.FreePages.Int64); err != nil {
		return err
	}
	result.FreePages.Valid = true
	wal, err := os.Stat(path + "-wal")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	result.WALBytes = sql.NullInt64{Valid: true}
	if err == nil {
		result.WALBytes.Int64 = wal.Size()
	}
	return nil
}

func erasurePhysicalReason(err error) string {
	var se sqlite3.Error
	if errors.As(err, &se) {
		switch se.Code {
		case sqlite3.ErrBusy, sqlite3.ErrLocked:
			return "busy"
		case sqlite3.ErrFull:
			return "disk_full"
		case sqlite3.ErrIoErr:
			return "io"
		}
	}
	return ""
}
