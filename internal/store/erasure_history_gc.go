package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureHistoryGCPending = `FROM erasure_history_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_history_redactions m WHERE m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

// Historical commands retain their metadata bindings. An ordinary history set
// has one independently sealed payload row per record_index, never a mutable
// rowid address or an invented single copy for the whole set.
func (s *Store) erasureHistoryGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureHistoryGCWorker())
}

func erasureHistoryGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_history_gc", pending: erasureHistoryGCPending, payloadLimit: 196608,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
			SELECT c.* ` + erasureHistoryGCPending + ` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
			ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
			SELECT * FROM erasure_history_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN copies c ON c.object_kind=o.object_kind AND c.object_id=o.object_id
			AND c.object_revision=o.object_revision WHERE o.receipt_id=(SELECT receipt_id FROM selected)
			AND o.object_kind IN ('contradiction_command','supersession_command','history_capture','history_record','composition','composition_notification')
			AND c.copy_id IS NULL)
		OR EXISTS(SELECT 1 FROM erasure_objects o JOIN supersession_commands c ON c.relation_id=o.object_id
			LEFT JOIN supersession_history_record_sets r USING(principal,command_id)
			WHERE o.receipt_id=(SELECT receipt_id FROM selected) AND o.object_kind='history_record' AND (
				r.record_count IS NULL OR r.record_count<1 OR
				r.record_count IS NOT (SELECT count(*) FROM supersession_history_records h WHERE h.principal=c.principal AND h.command_id=c.command_id) OR
				0 IS NOT (SELECT min(record_index) FROM supersession_history_records h WHERE h.principal=c.principal AND h.command_id=c.command_id) OR
				r.record_count-1 IS NOT (SELECT max(record_index) FROM supersession_history_records h WHERE h.principal=c.principal AND h.command_id=c.command_id)))
		OR EXISTS(SELECT 1 FROM copies c JOIN erasure_history_redactions m ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
			LEFT JOIN contradiction_commands d ON c.copy_kind='contradiction_command' AND d.relation_id=c.copy_id
			LEFT JOIN supersession_commands s ON c.copy_kind='supersession_command' AND s.relation_id=c.copy_id
			LEFT JOIN supersession_history_captures h ON c.copy_kind='history_capture' AND h.principal=c.principal AND h.command_id=c.command_id
			LEFT JOIN supersession_history_records r ON c.copy_kind='history_record' AND r.principal=c.principal AND r.command_id=c.command_id AND r.record_index+1=c.copy_revision
			LEFT JOIN erasure_history_record_redaction_updates u ON c.copy_kind='history_record' AND u.principal=c.principal AND u.command_id=c.command_id AND u.record_index+1=c.copy_revision
			LEFT JOIN supersession_temporal_compositions p ON c.copy_kind='composition' AND p.binding_id=c.copy_id
			LEFT JOIN supersession_temporal_notifications n ON c.copy_kind='composition_notification' AND n.binding_id=c.copy_id
			WHERE c.copy_kind='contradiction_command' AND d.request IS NOT m.marker OR c.copy_kind='supersession_command' AND s.request IS NOT m.marker
			OR c.copy_kind='history_capture' AND h.witness IS NOT m.marker OR c.copy_kind='history_record' AND r.record IS NOT u.record_marker
			OR c.copy_kind='composition' AND (p.request IS NOT m.marker OR p.selector IS NOT m.marker OR p.receipt IS NOT m.marker)
			OR c.copy_kind='composition_notification' AND n.notification IS NOT m.marker)`,
		size: erasureHistoryPayloadSize, seal: erasureHistoryPayloadSeal, redact: erasureHistoryPayloadRedact,
	}
}

func erasureHistoryPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	var query string
	switch key.CopyKind {
	case "contradiction_command":
		query = `SELECT length(CAST(request AS BLOB)) FROM contradiction_commands WHERE relation_id=? AND ?=1`
	case "supersession_command":
		query = `SELECT length(CAST(request AS BLOB)) FROM supersession_commands WHERE relation_id=? AND ?=1`
	case "history_capture":
		query = `SELECT length(CAST(h.witness AS BLOB)) FROM supersession_history_captures h JOIN supersession_commands c
			USING(principal,command_id) WHERE c.relation_id=? AND ?=1`
	case "history_record":
		query = `SELECT length(CAST(r.record AS BLOB)) FROM supersession_history_records r JOIN supersession_commands c
			USING(principal,command_id) WHERE c.relation_id=? AND r.record_index+1=?`
	case "composition":
		query = `SELECT length(CAST(request AS BLOB))+length(CAST(selector AS BLOB))+length(CAST(receipt AS BLOB))
			FROM supersession_temporal_compositions WHERE binding_id=? AND ?=1`
	case "composition_notification":
		query = `SELECT length(CAST(notification AS BLOB)) FROM supersession_temporal_notifications WHERE binding_id=? AND ?=1`
	default:
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, query, key.CopyID, key.CopyRevision).Scan(size)
}

func erasureHistoryPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_redactions
		(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision, size,
		max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
	return err
}

func erasureHistoryPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	marker := `(SELECT marker FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)`
	args := []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	var query string
	switch key.CopyKind {
	case "contradiction_command":
		query = `UPDATE contradiction_commands SET request=` + marker + ` WHERE relation_id=? AND ?=1`
	case "supersession_command":
		query = `UPDATE supersession_commands SET request=` + marker + ` WHERE relation_id=? AND ?=1`
	case "history_capture":
		query = `UPDATE supersession_history_captures SET witness=` + marker + ` WHERE EXISTS(SELECT 1 FROM supersession_commands c
			WHERE c.principal=supersession_history_captures.principal AND c.command_id=supersession_history_captures.command_id AND c.relation_id=? AND ?=1)`
	case "history_record":
		query = `UPDATE supersession_history_records SET record=(SELECT u.record_marker FROM erasure_history_record_redaction_updates u
			WHERE u.principal=supersession_history_records.principal AND u.command_id=supersession_history_records.command_id AND u.record_index=supersession_history_records.record_index)
			WHERE EXISTS(SELECT 1 FROM supersession_commands c WHERE c.principal=supersession_history_records.principal
			AND c.command_id=supersession_history_records.command_id AND c.relation_id=? AND supersession_history_records.record_index+1=?)`
		args = []any{key.CopyID, key.CopyRevision}
	case "composition":
		query = `UPDATE supersession_temporal_compositions SET request=` + marker + `,selector=` + marker + `,receipt=` + marker + ` WHERE binding_id=? AND ?=1`
		args = []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyKind, key.CopyID, key.CopyRevision,
			key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	case "composition_notification":
		query = `UPDATE supersession_temporal_notifications SET notification=` + marker + ` WHERE binding_id=? AND ?=1`
	default:
		return erasureNotFound()
	}
	updated, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}
