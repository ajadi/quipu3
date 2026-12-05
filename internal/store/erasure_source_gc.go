package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	erasureGCRows  = 128
	erasureGCBytes = 1 << 20
	erasureGCTime  = time.Second
)

// Private, partial S3 progress. Phase deliberately remains payloads: other
// durable-copy families, indexes, physical residue and backups are not done.
type erasurePayloadGCProgress struct {
	ReceiptID              string
	Revision               int64
	Phase                  string
	PendingReason          string
	RowsDone, BytesRemoved int64
	BatchRows              int
	BatchBytes             int64
	PayloadRowsRemaining   int
}

type erasureSourceGCProgress = erasurePayloadGCProgress

type erasureGCItem struct {
	erasureObjectKey
	CopyKind     string `json:"copy_kind,omitempty"`
	CopyID       string `json:"copy_id,omitempty"`
	CopyRevision int64  `json:"copy_revision,omitempty"`
}

type erasureGCWorker struct {
	operation, pending, plan, verify string
	payloadLimit                     int64
	validate                         func(context.Context, *sql.Tx, string) error
	advancesEpoch                    func(context.Context, *sql.Tx, erasureGCItem) (bool, error)
	size                             func(context.Context, *sql.Tx, erasureGCItem, *int64) error
	seal                             func(context.Context, *sql.Tx, domain.ErasureReceipt, erasureGCItem, int64) error
	redact                           func(context.Context, *sql.Tx, erasureGCItem) error
	step                             func(context.Context, *sql.Tx, domain.ErasureReceipt, erasureGCItem, int, int64) (erasureGCStep, error)
}

// Index reclamation may advance a metadata cursor without removing a payload.
type erasureGCStep struct {
	Rows    int
	Bytes   int64
	Changed bool
}

const erasureSourceGCPending = `FROM erasure_objects o WHERE o.receipt_id=?
	AND o.object_kind IN ('source','evidence','assertion') AND NOT EXISTS(
	SELECT 1 FROM erasure_payload_redactions m WHERE m.object_kind=o.object_kind
	AND m.object_id=o.object_id AND m.object_revision=o.object_revision)`

// Only trusted composition can supply owner and WritePolicy. Each retry checks
// current authority from the sealed metadata, without replaying erased bodies.
func (s *Store) erasureSourceGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasureSourceGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureSourceGCWorker())
}

func erasureSourceGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_source_gc", pending: erasureSourceGCPending, payloadLimit: 65536,
		plan: `SELECT object_kind,object_id,object_revision,'','',0 FROM (
			SELECT o.object_kind,o.object_id,o.object_revision ` + erasureSourceGCPending +
			` ORDER BY o.object_kind,o.object_id,o.object_revision LIMIT 128)
			ORDER BY object_kind,object_id,object_revision`,
		verify: `SELECT EXISTS(SELECT 1 FROM erasure_objects o
			JOIN erasure_payload_redactions m ON m.object_kind=o.object_kind
			AND m.object_id=o.object_id AND m.object_revision=o.object_revision
			LEFT JOIN intake_events i ON o.object_kind='source' AND i.receipt_id=o.object_id
			LEFT JOIN evidence_records e ON o.object_kind='evidence' AND e.evidence_id=o.object_id
			LEFT JOIN assertion_versions a ON o.object_kind='assertion' AND a.assertion_id=o.object_id AND a.version=o.object_revision
			WHERE o.receipt_id=? AND (
			(o.object_kind='source' AND (i.receipt_id IS NULL OR i.payload_state!='receipt' OR i.envelope!=m.marker)) OR
			(o.object_kind='evidence' AND (e.evidence_id IS NULL OR e.claimed_actor!=m.marker)) OR
			(o.object_kind='assertion' AND (a.assertion_id IS NULL OR a.interpretation!=m.marker))))`,
		size: erasureSourcePayloadSize, seal: erasureSourcePayloadSeal, redact: erasureSourcePayloadRedact,
	}
}

func (s *Store) erasurePayloadGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission, worker erasureGCWorker) (result erasurePayloadGCProgress, retErr error) {
	if owner == nil || admit == nil {
		return result, domain.Fail("policy_rejected", "erasure cleanup requires trusted owner and admission")
	}
	intent, _, err := knowledgeRequest(principal, selector, worker.operation, struct {
		CommandID string `json:"command_id"`
	}{commandID})
	if err != nil || !scopepolicy.Text(commandID) || len(commandID) > 128 {
		return result, domain.Invalid("erasure cleanup requires a command identity and explicit selector")
	}
	ctx, cancel := context.WithTimeout(parent, erasureGCTime)
	defer cancel()
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, ctx, expiry, retErr)
		if retErr != nil {
			result = erasurePayloadGCProgress{}
		}
	}()
	if err = s.erasureLock(ctx); err != nil {
		return result, err
	}
	defer s.authority.Unlock()
	if err = owner(ctx, principal); err != nil {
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
		if err := owner(work, principal); err != nil {
			return err
		}
		return p.access.current(work, g.tx, g)
	}
	if err = current(); err != nil {
		return result, err
	}
	result.ReceiptID = r.ReceiptID
	if err = g.tx.QueryRowContext(work, `SELECT revision,phase,pending_reason,payload_rows_done,payload_bytes_removed
		FROM erasure_gc WHERE receipt_id=?`, r.ReceiptID).Scan(&result.Revision, &result.Phase, &result.PendingReason,
		&result.RowsDone, &result.BytesRemoved); err != nil {
		return result, err
	}
	if result.Phase != "payloads" || result.Revision == math.MaxInt64 {
		return result, erasureNotFound()
	}
	oldReason := result.PendingReason
	// The bounded plan is identities only; policy rejection cannot read payloads.
	plan := []erasureGCItem{}
	err = erasureRows(work, g.tx, worker.plan, erasureGCRows, func(rows *sql.Rows) error {
		var key erasureGCItem
		if err := rows.Scan(&key.Kind, &key.ID, &key.Revision, &key.CopyKind, &key.CopyID, &key.CopyRevision); err != nil {
			return err
		}
		plan = append(plan, key)
		return nil
	}, r.ReceiptID)
	if err != nil {
		return result, err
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
		Rows      []erasureGCItem       `json:"rows"`
		Authority []scopepolicy.Object  `json:"current_authority"`
	}{intent, *r, plan, p.currentAuthority()}
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return result, g.contextError(err)
	}
	if err = current(); err != nil {
		return result, err
	}
	// A durable marker alone is not proof that its payload update committed.
	// Check the bodies only after both WritePolicy admissions. An incomplete
	// marker fails closed, rather than skipping the original row on retry.
	var incomplete bool
	if err = g.tx.QueryRowContext(work, worker.verify, r.ReceiptID).Scan(&incomplete); err != nil {
		return result, g.contextError(err)
	}
	if incomplete {
		return result, domain.Fail("policy_rejected", "payload redaction is incomplete")
	}
	if worker.validate != nil {
		if err = worker.validate(work, g.tx, r.ReceiptID); err != nil {
			return result, g.contextError(err)
		}
	}
	deadline, _ := work.Deadline()
	var last erasureObjectKey
	changed := false
	for _, key := range plan {
		// Leave time for durable progress/commit. A timer or shorter lease that
		// nevertheless expires rolls back this entire batch through the hook.
		if time.Until(deadline) <= 50*time.Millisecond {
			break
		}
		if err = current(); err != nil {
			return result, err
		}
		if worker.step != nil {
			if result.BatchRows == erasureGCRows {
				break
			}
			step, stepErr := worker.step(work, g.tx, *r, key, erasureGCRows-result.BatchRows, erasureGCBytes-result.BatchBytes)
			if stepErr != nil {
				return result, g.contextError(stepErr)
			}
			if step.Rows < 0 || step.Rows > erasureGCRows-result.BatchRows || step.Bytes < 0 || step.Bytes > erasureGCBytes-result.BatchBytes {
				return result, erasureBound()
			}
			result.BatchRows += step.Rows
			result.BatchBytes += step.Bytes
			changed = changed || step.Changed
			if step.Rows > 0 {
				last = key.erasureObjectKey
			}
			if step.Changed {
				if err = knowledgeFault("erasure_gc_after_payload"); err != nil {
					return result, err
				}
			}
			continue
		}
		var bytes int64
		if err = worker.size(work, g.tx, key, &bytes); err != nil {
			return result, g.contextError(err)
		}
		if bytes < 0 || bytes > worker.payloadLimit {
			return result, erasureBound()
		}
		if result.BatchBytes+bytes > erasureGCBytes {
			break
		}
		if err = worker.seal(work, g.tx, *r, key, bytes); err != nil {
			return result, g.contextError(err)
		}
		if err = worker.redact(work, g.tx, key); err != nil {
			return result, g.contextError(err)
		}
		if worker.advancesEpoch != nil {
			advanced, advanceErr := worker.advancesEpoch(work, g.tx, key)
			if advanceErr != nil {
				return result, g.contextError(advanceErr)
			}
			if advanced {
				// Preserve each original grant/lease and expect exactly one
				// canonical atom-update trigger, never arbitrary epoch changes.
				p.access = p.access.advanced()
			}
		}
		result.BatchRows++
		result.BatchBytes += bytes
		last = key.erasureObjectKey
		if err = knowledgeFault("erasure_gc_after_payload"); err != nil {
			return result, err
		}
	}
	if err = g.tx.QueryRowContext(work, `SELECT count(*) `+worker.pending, r.ReceiptID).Scan(&result.PayloadRowsRemaining); err != nil {
		return result, err
	}
	result.PendingReason = "none"
	if result.PayloadRowsRemaining > 0 {
		result.PendingReason = "budget"
	}
	if result.RowsDone > math.MaxInt64-int64(result.BatchRows) || result.BytesRemoved > math.MaxInt64-result.BatchBytes {
		return result, erasureBound()
	}
	if changed || result.BatchRows > 0 || result.PendingReason != oldReason {
		result.Revision++
		result.RowsDone += int64(result.BatchRows)
		result.BytesRemoved += result.BatchBytes
		_, err = g.tx.ExecContext(work, `UPDATE erasure_gc SET revision=?,
			cursor_kind=CASE WHEN ?=0 THEN cursor_kind ELSE ? END,cursor_key=CASE WHEN ?=0 THEN cursor_key ELSE ? END,
			payload_rows_done=?,payload_bytes_removed=?,pending_reason=?,updated_at=max(updated_at,?) WHERE receipt_id=?`,
			result.Revision, result.BatchRows, last.Kind, result.BatchRows, last.ID, result.RowsDone, result.BytesRemoved, result.PendingReason, knowledgeNow().UnixMicro(), r.ReceiptID)
		if err != nil {
			return result, g.contextError(err)
		}
	}
	if err = knowledgeFault("erasure_gc_before_commit"); err != nil {
		return result, err
	}
	if err = current(); err != nil {
		return result, err
	}
	if err = g.commit(); err != nil {
		return result, err
	}
	if err = g.close(); err != nil {
		return result, err
	}
	if err = owner(g.parent, principal); err != nil {
		return result, err
	}
	if err = p.access.current(g.parent, s.db, g); err != nil {
		return result, err
	}
	return result, nil
}

func erasureSourcePayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_payload_redactions
		(receipt_id,object_kind,object_id,object_revision,payload_bytes,redacted_at) VALUES(?,?,?,?,?,?)`,
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, size, max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
	return err
}

func erasureSourcePayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	switch key.Kind {
	case "source":
		return tx.QueryRowContext(ctx, `SELECT length(CAST(envelope AS BLOB)) FROM intake_events WHERE receipt_id=?`, key.ID).Scan(size)
	case "evidence":
		return tx.QueryRowContext(ctx, `SELECT length(CAST(claimed_actor AS BLOB)) FROM evidence_records WHERE evidence_id=?`, key.ID).Scan(size)
	case "assertion":
		return tx.QueryRowContext(ctx, `SELECT length(CAST(interpretation AS BLOB)) FROM assertion_versions WHERE assertion_id=? AND version=?`, key.ID, key.Revision).Scan(size)
	default:
		return erasureNotFound()
	}
}

func erasureSourcePayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	marker := `(SELECT marker FROM erasure_payload_redactions WHERE object_kind=? AND object_id=? AND object_revision=?)`
	var query string
	args := []any{key.Kind, key.ID, key.Revision, key.ID}
	switch key.Kind {
	case "source":
		query = `UPDATE intake_events SET payload_state='receipt',envelope=` + marker + ` WHERE receipt_id=?`
	case "evidence":
		query = `UPDATE evidence_records SET claimed_actor=` + marker + ` WHERE evidence_id=?`
	case "assertion":
		query = `UPDATE assertion_versions SET interpretation=` + marker + ` WHERE assertion_id=? AND version=?`
		args = append(args, key.Revision)
	default:
		return erasureNotFound()
	}
	updated, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return erasureNotFound()
	}
	return nil
}
