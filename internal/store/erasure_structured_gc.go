package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureStructuredGCPending = `FROM erasure_structured_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

// Resolve canonical copy keys from sealed metadata, including the Knowledge
// command edge. No payload is opened until both current WritePolicy admissions.
func (s *Store) erasureStructuredGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureStructuredGCWorker())
}

func erasureStructuredGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_structured_gc", pending: erasureStructuredGCPending, payloadLimit: 131072,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
			SELECT c.object_kind,c.object_id,c.object_revision,c.copy_kind,c.copy_id,c.copy_revision ` + erasureStructuredGCPending +
			` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
			ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),
		copies AS MATERIALIZED(SELECT * FROM erasure_structured_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN copies c ON c.object_kind=o.object_kind
			AND c.object_id=o.object_id AND c.object_revision=o.object_revision
			WHERE o.receipt_id=(SELECT receipt_id FROM selected)
			AND o.object_kind IN ('knowledge','knowledge_command','representation','representation_derivation','episode') AND c.copy_id IS NULL)
		OR EXISTS(SELECT 1 FROM copies c JOIN erasure_copy_redactions m ON m.copy_kind=c.copy_kind
			AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
			LEFT JOIN knowledge_versions k ON c.copy_kind='knowledge' AND k.knowledge_id=c.copy_id AND k.revision=c.copy_revision
			LEFT JOIN knowledge_commands q ON c.copy_kind='knowledge_command' AND q.knowledge_id=c.copy_id AND q.revision=c.copy_revision
			LEFT JOIN representations r ON c.copy_kind='representation' AND r.representation_id=c.copy_id AND r.revision=c.copy_revision
			LEFT JOIN representation_derivations d ON c.copy_kind='representation_derivation' AND d.representation_id=c.copy_id
			LEFT JOIN episodes h ON c.copy_kind='episode_header' AND h.episode_id=c.copy_id
			LEFT JOIN episode_entries e ON c.copy_kind='episode_entry' AND e.episode_id=c.copy_id AND e.sequence+1=c.copy_revision
			WHERE (c.copy_kind='knowledge' AND k.body IS NOT m.marker) OR (c.copy_kind='knowledge_command' AND q.request IS NOT m.marker)
			OR (c.copy_kind='representation' AND r.body IS NOT json_set(m.marker,'$.selection_summary',json_array(json(m.marker)),'$.applicable_detail',json_array(json(m.marker))))
			OR (c.copy_kind='representation_derivation' AND (d.intent IS NOT m.marker OR d.binding IS NOT json_set(m.marker,'$.sources',json_array(json(m.marker)))))
			OR (c.copy_kind='episode_header' AND h.header IS NOT m.marker)
			OR (c.copy_kind='episode_entry' AND e.entry IS NOT json_set(m.marker,'$.entry_id',e.entry_id)))`,
		size: erasureStructuredPayloadSize, seal: erasureStructuredPayloadSeal, redact: erasureStructuredPayloadRedact,
	}
}

func erasureStructuredPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	var query string
	args := []any{key.CopyID, key.CopyRevision}
	switch key.CopyKind {
	case "knowledge":
		query = `SELECT length(CAST(body AS BLOB)) FROM knowledge_versions WHERE knowledge_id=? AND revision=?`
	case "knowledge_command":
		query = `SELECT length(CAST(request AS BLOB)) FROM knowledge_commands WHERE knowledge_id=? AND revision=?`
	case "representation":
		query = `SELECT length(CAST(body AS BLOB)) FROM representations WHERE representation_id=? AND revision=?`
	case "representation_derivation":
		query = `SELECT length(CAST(d.intent AS BLOB))+length(CAST(d.binding AS BLOB)) FROM representation_derivations d
			JOIN representations r USING(representation_id) WHERE d.representation_id=? AND r.revision=?`
	case "episode_header":
		query = `SELECT length(CAST(header AS BLOB)) FROM episodes WHERE episode_id=? AND ?=1`
	case "episode_entry":
		query = `SELECT length(CAST(entry AS BLOB)) FROM episode_entries WHERE episode_id=? AND sequence+1=?`
	default:
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, query, args...).Scan(size)
}

func erasureStructuredPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_copy_redactions
		(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision, size,
		max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
	return err
}

func erasureStructuredPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	// The copy marker is global per canonical row, so overlapping receipts never
	// overwrite its first seal or count the same payload twice.
	marker := `(SELECT marker FROM erasure_copy_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)`
	args := []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	var query string
	switch key.CopyKind {
	case "knowledge":
		query = `UPDATE knowledge_versions SET body=` + marker + ` WHERE knowledge_id=? AND revision=?`
	case "knowledge_command":
		query = `UPDATE knowledge_commands SET request=` + marker + ` WHERE knowledge_id=? AND revision=?`
	case "representation":
		query = `UPDATE representations SET body=(SELECT json_set(marker,'$.selection_summary',json_array(json(marker)),
			'$.applicable_detail',json_array(json(marker))) FROM erasure_copy_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)
			WHERE representation_id=? AND revision=?`
	case "representation_derivation":
		query = `UPDATE representation_derivations SET intent=` + marker + `,binding=(SELECT json_set(marker,'$.sources',json_array(json(marker)))
			FROM erasure_copy_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?) WHERE representation_id=? AND EXISTS(
			SELECT 1 FROM representations r WHERE r.representation_id=representation_derivations.representation_id AND r.revision=?)`
		args = []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	case "episode_header":
		query = `UPDATE episodes SET header=` + marker + ` WHERE episode_id=? AND ?=1`
	case "episode_entry":
		query = `UPDATE episode_entries SET entry=json_set(` + marker + `,'$.entry_id',entry_id) WHERE episode_id=? AND sequence+1=?`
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
