package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The pure SQLite function binds metadata to the exact same canonical identity
// as discovery. Native writer guards do not depend on this connection-local UDF.
func erasureRetainedCopyID(kind, a, b, c, d string) (string, error) {
	invalid := func() (string, error) { return "", errors.New("invalid retained-copy address") }
	if a == "" {
		return invalid()
	}
	switch kind {
	case "selection", "selection_event":
		if b != "" || c != "" || d != "" {
			return invalid()
		}
		return a, nil
	case "consolidation_plan", "consolidation_selection", "knowledge_rebuild_plan":
		if b == "" || c != "" || d != "" {
			return invalid()
		}
		if kind == "knowledge_rebuild_plan" {
			return erasureRebuildID(a, b), nil
		}
		stage := "plan"
		if kind == "consolidation_selection" {
			stage = "selection"
		}
		return erasureConsolidationID(a, stage, b), nil
	case "cutover_receipt":
		if b == "" || c == "" || d != "" {
			return invalid()
		}
		return erasureCutoverID("receipt", a, b, c), nil
	case "cutover_decision":
		if b == "" || c == "" || d == "" {
			return invalid()
		}
		return erasureCutoverID("decision", a, b, c, d), nil
	default:
		return invalid()
	}
}

const erasureRetainedGCPending = `FROM erasure_retained_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=c.copy_kind
	AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

// Retained workflow/cutover rows keep their IDs, NULL stages, hashes and reference
// manifests. Payload fields are sealed once; public erasure remains unavailable
// until the remaining physical-residue and backup/restore protocol is accepted.
func (s *Store) erasureRetainedGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureRetainedGCWorker())
}

func erasureRetainedGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_retained_gc", pending: erasureRetainedGCPending, payloadLimit: 98304,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
			SELECT c.* ` + erasureRetainedGCPending + ` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
			ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
			SELECT * FROM erasure_retained_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		SELECT EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=(SELECT receipt_id FROM selected)
			AND o.object_kind IN ('selection','selection_event','consolidation_plan','consolidation_selection','knowledge_rebuild_plan','cutover_receipt','cutover_decision')
			AND NOT EXISTS(SELECT 1 FROM copies v WHERE v.object_kind=o.object_kind AND v.object_id=o.object_id AND v.object_revision=o.object_revision))
		OR EXISTS(SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN knowledge_selections c ON c.output_id=v.address_a
			WHERE v.copy_kind='selection' AND (c.output_id IS NULL OR c.consumer_claim IS NOT m.claim_marker)
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN selection_events c ON c.evidence_id=v.address_a
			WHERE v.copy_kind='selection_event' AND (c.evidence_id IS NULL OR c.event_metadata IS NOT m.marker)
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN consolidation_plans c ON c.principal=v.address_a AND c.consolidation_id=v.address_b
			WHERE v.copy_kind='consolidation_plan' AND (c.principal IS NULL OR c.selector IS NOT m.marker OR c.request IS NOT m.marker OR c.candidate IS NOT CASE WHEN c.candidate_digest IS NULL THEN NULL ELSE m.marker END OR c.application IS NOT CASE WHEN c.application_command IS NULL THEN NULL ELSE m.marker END)
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN consolidation_selections c ON c.principal=v.address_a AND c.selection_id=v.address_b
			WHERE v.copy_kind='consolidation_selection' AND (c.principal IS NULL OR c.selector IS NOT m.marker OR c.request IS NOT m.marker OR c.receipt IS NOT m.marker)
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN knowledge_rebuild_plans c ON c.principal=v.address_a AND c.command_id=v.address_b
			WHERE v.copy_kind='knowledge_rebuild_plan' AND (c.principal IS NULL OR c.selector IS NOT m.marker OR c.plan IS NOT m.marker)
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN cutover_receipts c ON c.origin_id=v.address_a AND c.table_name=v.address_b AND c.local_key=v.address_c
			WHERE v.copy_kind='cutover_receipt' AND (c.origin_id IS NULL OR c.payload IS NOT CAST(m.marker AS BLOB))
		UNION ALL
		SELECT 1 FROM copies v JOIN erasure_retained_redactions m
			ON m.copy_kind=v.copy_kind AND m.copy_id=v.copy_id AND m.copy_revision=v.copy_revision
			LEFT JOIN cutover_decisions c ON c.run_id=v.address_a AND c.source_id=v.address_b AND c.kind=v.address_c AND c.local_key=v.address_d
			WHERE v.copy_kind='cutover_decision' AND (c.run_id IS NULL OR c.payload IS NOT CAST(m.marker AS BLOB)))`,
		size: erasureRetainedPayloadSize, seal: erasureRetainedPayloadSeal, redact: erasureRetainedPayloadRedact,
	}
}

func erasureRetainedPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	var query string
	switch key.CopyKind {
	case "selection":
		query = `SELECT length(CAST(c.consumer_claim AS BLOB)) FROM knowledge_selections c JOIN erasure_retained_copies v ON c.output_id=v.address_a
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "selection_event":
		query = `SELECT length(CAST(c.event_metadata AS BLOB)) FROM selection_events c JOIN erasure_retained_copies v ON c.evidence_id=v.address_a
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "consolidation_plan":
		query = `SELECT length(CAST(c.selector AS BLOB))+length(CAST(c.request AS BLOB))+coalesce(length(CAST(c.candidate AS BLOB)),0)+coalesce(length(CAST(c.application AS BLOB)),0) FROM consolidation_plans c JOIN erasure_retained_copies v ON c.principal=v.address_a AND c.consolidation_id=v.address_b
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "consolidation_selection":
		query = `SELECT length(CAST(c.selector AS BLOB))+length(CAST(c.request AS BLOB))+length(CAST(c.receipt AS BLOB)) FROM consolidation_selections c JOIN erasure_retained_copies v ON c.principal=v.address_a AND c.selection_id=v.address_b
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "knowledge_rebuild_plan":
		query = `SELECT length(CAST(c.selector AS BLOB))+length(CAST(c.plan AS BLOB)) FROM knowledge_rebuild_plans c JOIN erasure_retained_copies v ON c.principal=v.address_a AND c.command_id=v.address_b
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "cutover_receipt":
		query = `SELECT length(CAST(c.payload AS BLOB)) FROM cutover_receipts c JOIN erasure_retained_copies v ON c.origin_id=v.address_a AND c.table_name=v.address_b AND c.local_key=v.address_c
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	case "cutover_decision":
		query = `SELECT length(CAST(c.payload AS BLOB)) FROM cutover_decisions c JOIN erasure_retained_copies v ON c.run_id=v.address_a AND c.source_id=v.address_b AND c.kind=v.address_c AND c.local_key=v.address_d
			WHERE v.copy_kind=? AND v.copy_id=? AND v.copy_revision=? LIMIT 1`
	default:
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, query, key.CopyKind, key.CopyID, key.CopyRevision).Scan(size)
}

func erasureRetainedPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	sealed, err := tx.ExecContext(ctx, `INSERT INTO erasure_retained_redactions
		(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,address_a,address_b,address_c,address_d,payload_bytes,redacted_at)
		SELECT receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,address_a,address_b,address_c,address_d,?,?
		FROM erasure_retained_copies WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?
		AND copy_kind=? AND copy_id=? AND copy_revision=?`, size, max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()),
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision)
	if err != nil {
		return err
	}
	count, err := sealed.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}

func erasureRetainedPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	var query string
	switch key.CopyKind {
	case "selection":
		query = `UPDATE knowledge_selections SET consumer_claim=(SELECT claim_marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=knowledge_selections.output_id)`
	case "selection_event":
		query = `UPDATE selection_events SET event_metadata=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=selection_events.evidence_id)`
	case "consolidation_plan":
		query = `UPDATE consolidation_plans SET selector=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision),
			request=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision),
			candidate=CASE WHEN candidate IS NULL THEN NULL ELSE (SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision) END,
			application=CASE WHEN application IS NULL THEN NULL ELSE (SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision) END
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=consolidation_plans.principal AND m.address_b=consolidation_plans.consolidation_id)`
	case "consolidation_selection":
		query = `UPDATE consolidation_selections SET selector=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision),
			request=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision),
			receipt=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=consolidation_selections.principal AND m.address_b=consolidation_selections.selection_id)`
	case "knowledge_rebuild_plan":
		query = `UPDATE knowledge_rebuild_plans SET selector=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision),
			plan=(SELECT marker FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=knowledge_rebuild_plans.principal AND m.address_b=knowledge_rebuild_plans.command_id)`
	case "cutover_receipt":
		query = `UPDATE cutover_receipts SET payload=(SELECT CAST(marker AS BLOB) FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=cutover_receipts.origin_id AND m.address_b=cutover_receipts.table_name AND m.address_c=cutover_receipts.local_key)`
	case "cutover_decision":
		query = `UPDATE cutover_decisions SET payload=(SELECT CAST(marker AS BLOB) FROM erasure_retained_redactions WHERE copy_kind=@kind AND copy_id=@id AND copy_revision=@revision)
			WHERE EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind=@kind
			AND m.copy_id=@id AND m.copy_revision=@revision AND m.address_a=cutover_decisions.run_id AND m.address_b=cutover_decisions.source_id AND m.address_c=cutover_decisions.kind AND m.address_d=cutover_decisions.local_key)`
	default:
		return erasureNotFound()
	}
	updated, err := tx.ExecContext(ctx, query, sql.Named("kind", key.CopyKind), sql.Named("id", key.CopyID), sql.Named("revision", key.CopyRevision))
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err == nil && count != 1 {
		return erasureNotFound()
	}
	return err
}
