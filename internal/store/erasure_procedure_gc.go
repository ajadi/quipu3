package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

const erasureProcedurePending = `FROM erasure_procedure_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_procedure_redactions m WHERE m.copy_kind=c.copy_kind
	AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

func erasureProcedureGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_procedure_gc", pending: erasureProcedurePending, payloadLimit: 32768,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
		 SELECT c.* ` + erasureProcedurePending + ` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
		 ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
		 SELECT * FROM erasure_procedure_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		 SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN procedure_records r ON r.candidate_id=o.object_id
		 WHERE o.receipt_id=(SELECT receipt_id FROM selected) AND o.object_kind='procedure'
		 AND (r.candidate_id IS NULL OR r.head_revision!=o.object_revision
		 OR (SELECT count(*) FROM copies c WHERE c.object_id=o.object_id AND c.copy_kind='recipe')!=o.object_revision
		 OR (SELECT count(*) FROM copies c WHERE c.object_id=o.object_id AND c.copy_kind='command')!=o.object_revision))
		 OR EXISTS(SELECT 1 FROM copies c LEFT JOIN erasure_procedure_redactions m
		 ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
		 LEFT JOIN procedure_versions v ON v.candidate_id=c.copy_id AND v.revision=c.copy_revision
		 LEFT JOIN procedure_commands q ON q.candidate_id=c.copy_id AND q.revision=c.copy_revision
		 WHERE m.receipt_id IS NOT NULL AND ((c.copy_kind='recipe' AND v.payload IS NOT m.marker)
		 OR (c.copy_kind='command' AND q.payload IS NOT m.marker)))`,
		size: erasureProcedurePayloadSize, seal: erasureProcedurePayloadSeal, redact: erasureProcedurePayloadRedact,
	}
}

func erasureProcedurePayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	table, err := erasureProcedureCopyTable(key.CopyKind)
	if err != nil {
		return err
	}
	return tx.QueryRowContext(ctx, `SELECT length(CAST(payload AS BLOB)) FROM `+table+` WHERE candidate_id=? AND revision=?`, key.CopyID, key.CopyRevision).Scan(size)
}

func erasureProcedureCopyTable(kind string) (string, error) {
	switch kind {
	case "recipe":
		return "procedure_versions", nil
	case "command":
		return "procedure_commands", nil
	default:
		return "", erasureNotFound()
	}
}

func erasureProcedurePayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO erasure_procedure_redactions
	 (receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at)
	 SELECT receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,?,?
	 FROM erasure_procedure_copies WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?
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

func erasureProcedurePayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	table, err := erasureProcedureCopyTable(key.CopyKind)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE `+table+` SET payload=(SELECT marker FROM erasure_procedure_redactions
	 WHERE copy_kind=? AND copy_id=? AND copy_revision=?) WHERE candidate_id=? AND revision=?`,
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
