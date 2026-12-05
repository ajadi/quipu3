package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureFTSGCPending = `FROM erasure_atom_copies c WHERE c.receipt_id=?
	AND c.copy_kind IN ('atom_fts','atom_legacy_fts') AND NOT EXISTS(
	SELECT 1 FROM erasure_fts_scrubs f WHERE f.receipt_id=c.receipt_id
	AND f.copy_kind=c.copy_kind AND f.complete=1)`

// FTS5 deletion hides postings but leaves old terms in allocated index blocks.
// Incremental merge discards those blocks without rebuilding erased atom bodies.
// Free-page/WAL reclamation remains a separate physical-maintenance boundary.
func (s *Store) erasureFTSGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	if owner == nil {
		return erasurePayloadGCProgress{}, domain.Fail("policy_rejected", "FTS cleanup requires trusted owner")
	}
	physicalOwner := func(c context.Context, p string) error {
		if s.owner == nil || s.owner.file == nil {
			return domain.Fail("policy_rejected", "FTS cleanup requires the exclusive store owner")
		}
		return owner(c, p)
	}
	return s.erasurePayloadGC(parent, principal, selector, commandID, physicalOwner, admit, erasureGCWorker{
		operation: "erasure_fts_gc", pending: erasureFTSGCPending,
		plan: `WITH selected AS (SELECT c.*,row_number() OVER(PARTITION BY copy_kind ORDER BY copy_id,copy_revision) AS rank
			` + erasureFTSGCPending + `)
			SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision
			FROM selected WHERE rank=1 ORDER BY copy_kind`,
		verify: `SELECT EXISTS(SELECT 1 ` + erasureAtomGCPending + `)`,
		validate: func(ctx context.Context, tx *sql.Tx, receipt string) error {
			// Reuse the complete body/seal proof. A forged marker must not permit
			// a merge to be reported complete while original postings remain live.
			worker := erasureAtomGCWorker()
			var incomplete bool
			if err := tx.QueryRowContext(ctx, worker.verify, receipt).Scan(&incomplete); err != nil {
				return err
			}
			if incomplete {
				return domain.Fail("policy_rejected", "FTS cleanup requires complete atom redaction")
			}
			return worker.validate(ctx, tx, receipt)
		},
		step: erasureFTSStep,
	})
}

func erasureFTSStep(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem,
	_ int, _ int64) (erasureGCStep, error) {
	var table string
	switch key.CopyKind {
	case "atom_fts":
		table = "atom_fts"
	case "atom_legacy_fts":
		table = "legacy_atom_fts"
	default:
		return erasureGCStep{}, erasureNotFound()
	}
	updated := max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro())
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_fts_scrubs(receipt_id,copy_kind,merge_started,merge_steps,complete,updated_at)
		SELECT ?,?,0,0,0,? WHERE NOT EXISTS(SELECT 1 FROM erasure_fts_scrubs WHERE receipt_id=? AND copy_kind=?)`,
		receipt.ReceiptID, key.CopyKind, updated, receipt.ReceiptID, key.CopyKind); err != nil {
		return erasureGCStep{}, err
	}
	var started bool
	if err := tx.QueryRowContext(ctx, `SELECT merge_started FROM erasure_fts_scrubs WHERE receipt_id=? AND copy_kind=?`,
		receipt.ReceiptID, key.CopyKind).Scan(&started); err != nil {
		return erasureGCStep{}, err
	}
	// The negative first command joins all current levels into the merge.
	// Subsequent positive commands continue it instead of starting a new cohort.
	pages := 16
	if !started {
		pages = -pages
	}
	var before, after int64
	if err := tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before); err != nil {
		return erasureGCStep{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+`(`+table+`,rank) VALUES('merge',?)`, pages); err != nil {
		return erasureGCStep{}, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after); err != nil {
		return erasureGCStep{}, err
	}
	// FTS5's incremental-merge completion witness is fewer than two changes.
	// A step that performed a merge is followed by a confirming bounded retry.
	_, err := tx.ExecContext(ctx, `UPDATE erasure_fts_scrubs SET merge_started=1,merge_steps=merge_steps+1,
		complete=?,updated_at=max(updated_at,?) WHERE receipt_id=? AND copy_kind=?`,
		after-before < 2, updated, receipt.ReceiptID, key.CopyKind)
	return erasureGCStep{Changed: err == nil}, err
}
