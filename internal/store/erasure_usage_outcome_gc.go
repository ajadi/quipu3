package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

const erasureUsageOutcomePending = `FROM erasure_usage_outcome_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_usage_outcome_redactions m WHERE m.copy_kind=c.copy_kind
	AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

func erasureUsageOutcomeGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_usage_outcome_gc", pending: erasureUsageOutcomePending, payloadLimit: 24576,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
		 SELECT c.* ` + erasureUsageOutcomePending + ` ORDER BY c.copy_id LIMIT 128) ORDER BY copy_id`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
		 SELECT * FROM erasure_usage_outcome_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		 SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN usage_outcomes r ON r.observation_id=o.object_id
		 WHERE o.receipt_id=(SELECT receipt_id FROM selected) AND o.object_kind='usage_outcome'
		 AND (r.observation_id IS NULL OR o.object_revision!=1
		 OR (SELECT count(*) FROM copies c WHERE c.object_id=o.object_id)!=1))
		 OR EXISTS(SELECT 1 FROM copies c JOIN erasure_usage_outcome_redactions m
		 ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
		 JOIN usage_outcomes r ON r.observation_id=c.copy_id WHERE r.payload IS NOT m.marker)`,
		size: erasureUsageOutcomePayloadSize, seal: erasureUsageOutcomePayloadSeal, redact: erasureUsageOutcomePayloadRedact,
	}
}

func erasureUsageOutcomePayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	if key.Kind != "usage_outcome" || key.CopyKind != "observation" || key.Revision != 1 || key.CopyRevision != 1 || key.ID != key.CopyID {
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, `SELECT length(CAST(payload AS BLOB)) FROM usage_outcomes WHERE observation_id=?`, key.CopyID).Scan(size)
}

func erasureUsageOutcomePayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO erasure_usage_outcome_redactions
	 (receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at)
	 SELECT receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,?,?
	 FROM erasure_usage_outcome_copies WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?
	 AND copy_kind=? AND copy_id=? AND copy_revision=?`, size, max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()),
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}

func erasureUsageOutcomePayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	result, err := tx.ExecContext(ctx, `UPDATE usage_outcomes SET payload=(SELECT marker FROM erasure_usage_outcome_redactions
	 WHERE copy_kind=? AND copy_id=? AND copy_revision=?) WHERE observation_id=?`, key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}
