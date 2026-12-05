package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

const erasureSoloGCPending = `FROM erasure_objects o WHERE o.receipt_id=? AND o.object_kind='solo_payload'
	AND NOT EXISTS(SELECT 1 FROM solo_payload_redactions m WHERE m.payload_id=o.object_id)`

func erasureSoloGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_solo_gc", pending: erasureSoloGCPending, payloadLimit: 65536,
		plan: `SELECT object_kind,object_id,object_revision,'','',0 FROM (
		 SELECT o.object_kind,o.object_id,o.object_revision ` + erasureSoloGCPending + ` ORDER BY o.object_id LIMIT 128) ORDER BY object_id`,
		verify: `SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN solo_payloads p ON p.payload_id=o.object_id
		 LEFT JOIN solo_payload_redactions m ON m.payload_id=o.object_id
		 LEFT JOIN erasure_objects proof ON proof.receipt_id=m.receipt_id AND proof.object_kind=m.object_kind
		 AND proof.object_id=m.payload_id AND proof.object_revision=m.object_revision
		 LEFT JOIN erasure_receipts r ON r.receipt_id=m.receipt_id
		 WHERE o.receipt_id=? AND o.object_kind='solo_payload' AND (o.object_revision!=1 OR p.payload_id IS NULL
		 OR o.binding_hash IS NOT p.content_digest
		 OR (m.payload_id IS NULL AND (p.payload_state!='present' OR p.content IS NULL))
		 OR (m.payload_id IS NOT NULL AND (m.original_digest IS NOT p.content_digest OR m.object_kind!='solo_payload'
		 OR m.object_revision!=1 OR m.redacted_at<p.admitted_at OR p.payload_state!='receipt_redacted' OR p.content IS NOT NULL
		 OR proof.binding_hash IS NOT p.content_digest OR r.core_id IS NOT p.core_id OR r.policy_epoch<p.policy_epoch))))`,
		size: erasureSoloPayloadSize, seal: erasureSoloPayloadSeal, redact: erasureSoloPayloadRedact,
	}
}

func erasureSoloPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	if key.Kind != "solo_payload" || key.Revision != 1 || key.CopyKind != "" || key.CopyID != "" || key.CopyRevision != 0 {
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, `SELECT length(CAST(content AS BLOB)) FROM solo_payloads WHERE payload_id=? AND payload_state='present' AND content IS NOT NULL`, key.ID).Scan(size)
}

func erasureSoloPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	var content, digest string
	var admitted int64
	if err := tx.QueryRowContext(ctx, `SELECT p.content,p.content_digest,p.admitted_at FROM solo_payloads p
	 JOIN erasure_objects o ON o.object_kind='solo_payload' AND o.object_id=p.payload_id AND o.object_revision=1
	 WHERE o.receipt_id=? AND p.payload_id=? AND p.payload_state='present' AND p.content IS NOT NULL
	 AND o.binding_hash=p.content_digest AND length(CAST(p.content AS BLOB))=?`, receipt.ReceiptID, key.ID, size).Scan(&content, &digest, &admitted); err != nil {
		return err
	}
	// The retained digest binds discovery to actual bytes before the trigger
	// removes them. A forged metadata digest cannot authorize physical erasure.
	if size < 0 || size > 65536 || int64(len(content)) != size || soloDigest([]byte(content)) != digest {
		return domain.Fail("integrity_failure", "Solo erasure payload digest differs")
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO solo_payload_redactions(payload_id,receipt_id,original_digest,redacted_at) VALUES(?,?,?,?)`,
		key.ID, receipt.ReceiptID, digest, max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro(), admitted))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}

func erasureSoloPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	// Schema061 applies the only permitted payload mutation when the marker is
	// inserted. Verify that effect instead of issuing a second UPDATE.
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payloads p JOIN solo_payload_redactions m ON m.payload_id=p.payload_id
	 JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.payload_id AND o.object_revision=m.object_revision
	 WHERE p.payload_id=? AND p.payload_state='receipt_redacted' AND p.content IS NULL
	 AND m.original_digest=p.content_digest AND o.binding_hash=p.content_digest AND m.redacted_at>=p.admitted_at)`, key.ID).Scan(&valid)
	if err == nil && !valid {
		return domain.Fail("integrity_failure", "Solo payload redaction is inconsistent")
	}
	return err
}
