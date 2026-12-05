package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

const erasureWorkingContextPending = `FROM erasure_working_context_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_working_context_redactions m WHERE m.copy_kind=c.copy_kind
	AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

func erasureWorkingContextGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_working_context_gc", pending: erasureWorkingContextPending, payloadLimit: 32768,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
		 SELECT c.* ` + erasureWorkingContextPending + ` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
		 ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
		 SELECT * FROM erasure_working_context_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		 SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN working_context_records r ON r.context_id=o.object_id
		 WHERE o.receipt_id=(SELECT receipt_id FROM selected) AND o.object_kind='working_context'
		 AND (r.context_id IS NULL OR r.head_revision!=o.object_revision
		 OR (SELECT count(*) FROM copies c WHERE c.object_id=o.object_id AND c.copy_kind='recipe')!=o.object_revision
		 OR (SELECT count(*) FROM copies c WHERE c.object_id=o.object_id AND c.copy_kind='command')!=o.object_revision))
		 OR EXISTS(SELECT 1 FROM copies c LEFT JOIN erasure_working_context_redactions m
		 ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
		 LEFT JOIN working_context_versions v ON v.context_id=c.copy_id AND v.revision=c.copy_revision
		 LEFT JOIN working_context_commands q ON q.context_id=c.copy_id AND q.revision=c.copy_revision
		 WHERE m.receipt_id IS NOT NULL AND ((c.copy_kind='recipe' AND v.payload IS NOT m.marker)
		 OR (c.copy_kind='command' AND q.payload IS NOT m.marker)))`,
		size: erasureWorkingContextPayloadSize, seal: erasureWorkingContextPayloadSeal, redact: erasureWorkingContextPayloadRedact,
	}
}

func erasureWorkingContextPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	table, err := erasureWorkingContextCopyTable(key.CopyKind)
	if err != nil {
		return err
	}
	return tx.QueryRowContext(ctx, `SELECT length(CAST(payload AS BLOB)) FROM `+table+` WHERE context_id=? AND revision=?`, key.CopyID, key.CopyRevision).Scan(size)
}

func erasureWorkingContextCopyTable(kind string) (string, error) {
	switch kind {
	case "recipe":
		return "working_context_versions", nil
	case "command":
		return "working_context_commands", nil
	default:
		return "", erasureNotFound()
	}
}

func erasureWorkingContextPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO erasure_working_context_redactions
	 (receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at)
	 SELECT receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,?,?
	 FROM erasure_working_context_copies WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?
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

func erasureWorkingContextPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	table, err := erasureWorkingContextCopyTable(key.CopyKind)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE `+table+` SET payload=(SELECT marker FROM erasure_working_context_redactions
	 WHERE copy_kind=? AND copy_id=? AND copy_revision=?) WHERE context_id=? AND revision=?`,
		key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}
