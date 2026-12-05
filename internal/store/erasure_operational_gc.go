package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureOperationalGCPending = `FROM erasure_operational_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_operational_redactions m WHERE m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

// State effect/checkpoint rows carry only retained metadata. Resolve the five
// content-bearing families from sealed identities and immutable State edges.
func (s *Store) erasureOperationalGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureOperationalGCWorker())
}

func erasureOperationalGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_operational_gc", pending: erasureOperationalGCPending, payloadLimit: 131072,
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
			SELECT c.* ` + erasureOperationalGCPending + ` ORDER BY c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
			ORDER BY copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
			SELECT * FROM erasure_operational_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN copies c ON c.object_kind=o.object_kind AND c.object_id=o.object_id
			AND c.object_revision=o.object_revision WHERE o.receipt_id=(SELECT receipt_id FROM selected)
			AND o.object_kind IN ('memory_candidate','memory_effect','maintenance_job','state_projection','state_view') AND c.copy_id IS NULL)
		OR EXISTS(SELECT 1 FROM copies c JOIN erasure_operational_redactions m ON m.copy_kind=c.copy_kind
			AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
			LEFT JOIN memory_policy_candidates a ON c.copy_kind='memory_candidate' AND a.atom_id=c.copy_id
			LEFT JOIN memory_policy_effects e ON c.copy_kind='memory_effect' AND e.receipt_id=c.copy_id
			LEFT JOIN maintenance_jobs j ON c.copy_kind='maintenance_job' AND j.job_id=c.copy_id
			LEFT JOIN state_projection p ON c.copy_kind='state_projection' AND p.project_scope=c.project_scope
				AND p.kind=c.entity_kind AND p.entity_id=c.entity_id AND p.revision=c.copy_revision
			LEFT JOIN state_retention_views v ON c.copy_kind='state_view' AND v.project_scope=c.project_scope
				AND v.kind=c.entity_kind AND v.entity_id=c.entity_id AND v.horizon_sequence=c.copy_revision
			WHERE c.copy_kind='memory_candidate' AND a.candidate IS NOT m.marker OR c.copy_kind='memory_effect' AND e.effect IS NOT m.marker
			OR c.copy_kind='maintenance_job' AND (j.input IS NOT m.marker OR j.result IS NOT CASE WHEN j.state='succeeded' THEN m.marker END)
			OR c.copy_kind='state_projection' AND (p.status IS NOT m.marker OR p.detail IS NOT m.marker)
			OR c.copy_kind='state_view' AND v.payload IS NOT m.marker)`,
		size: erasureOperationalPayloadSize, seal: erasureOperationalPayloadSeal, redact: erasureOperationalPayloadRedact,
	}
}

func erasureOperationalPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	var query string
	switch key.CopyKind {
	case "memory_candidate":
		query = `SELECT length(CAST(candidate AS BLOB)) FROM memory_policy_candidates WHERE atom_id=? AND ?=1`
	case "memory_effect":
		query = `SELECT length(CAST(effect AS BLOB)) FROM memory_policy_effects WHERE receipt_id=? AND ?=1`
	case "maintenance_job":
		query = `SELECT length(CAST(input AS BLOB))+coalesce(length(CAST(result AS BLOB)),0) FROM maintenance_jobs WHERE job_id=? AND ?=1`
	case "state_projection":
		query = `SELECT length(CAST(p.status AS BLOB))+length(CAST(p.detail AS BLOB)) FROM state_projection p
			WHERE EXISTS(SELECT 1 FROM erasure_operational_copies c WHERE c.copy_kind='state_projection' AND c.copy_id=? AND c.copy_revision=?
				AND p.project_scope=c.project_scope AND p.kind=c.entity_kind AND p.entity_id=c.entity_id AND p.revision=c.copy_revision)`
	case "state_view":
		query = `SELECT length(CAST(v.payload AS BLOB)) FROM state_retention_views v
			WHERE EXISTS(SELECT 1 FROM erasure_operational_copies c WHERE c.copy_kind='state_view' AND c.copy_id=? AND c.copy_revision=?
				AND v.project_scope=c.project_scope AND v.kind=c.entity_kind AND v.entity_id=c.entity_id AND v.horizon_sequence=c.copy_revision)`
	default:
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, query, key.CopyID, key.CopyRevision).Scan(size)
}

func erasureOperationalPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_operational_redactions
		(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision, size,
		max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
	return err
}

func erasureOperationalPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	marker := `(SELECT marker FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)`
	args := []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	var query string
	switch key.CopyKind {
	case "memory_candidate":
		query = `UPDATE memory_policy_candidates SET candidate=` + marker + ` WHERE atom_id=? AND ?=1`
	case "memory_effect":
		query = `UPDATE memory_policy_effects SET effect=` + marker + ` WHERE receipt_id=? AND ?=1`
	case "maintenance_job":
		query = `UPDATE maintenance_jobs SET input=` + marker + `,result=CASE WHEN result IS NOT NULL THEN ` + marker + ` END WHERE job_id=? AND ?=1`
		args = []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	case "state_projection":
		query = `UPDATE state_projection SET status=` + marker + `,detail=` + marker + ` WHERE EXISTS(
			SELECT 1 FROM erasure_operational_copies c WHERE c.copy_kind='state_projection' AND c.copy_id=? AND c.copy_revision=?
			AND state_projection.project_scope=c.project_scope AND state_projection.kind=c.entity_kind
			AND state_projection.entity_id=c.entity_id AND state_projection.revision=c.copy_revision)`
		args = []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	case "state_view":
		query = `UPDATE state_retention_views SET payload=` + marker + ` WHERE EXISTS(
			SELECT 1 FROM erasure_operational_copies c WHERE c.copy_kind='state_view' AND c.copy_id=? AND c.copy_revision=?
			AND state_retention_views.project_scope=c.project_scope AND state_retention_views.kind=c.entity_kind
			AND state_retention_views.entity_id=c.entity_id AND state_retention_views.horizon_sequence=c.copy_revision)`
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
