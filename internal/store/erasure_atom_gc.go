package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureAtomGCPending = `FROM erasure_atom_copies c WHERE c.receipt_id=? AND NOT EXISTS(
	SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision)`

func (s *Store) erasureAtomGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureAtomGCWorker())
}

func erasureAtomGCWorker() erasureGCWorker {
	return erasureGCWorker{
		operation: "erasure_atom_gc", pending: erasureAtomGCPending, payloadLimit: 131072,
		// FTS deletion needs the original folded text. Process all other copies
		// before the atom body, including across row/byte-limited restarts.
		plan: `SELECT object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision FROM (
			SELECT c.* ` + erasureAtomGCPending + ` ORDER BY c.copy_kind='atom',c.copy_kind,c.copy_id,c.copy_revision LIMIT 128)
			ORDER BY copy_kind='atom',copy_kind,copy_id,copy_revision`,
		verify: `WITH selected AS (SELECT ? AS receipt_id),copies AS MATERIALIZED(
			SELECT * FROM erasure_atom_copies WHERE receipt_id=(SELECT receipt_id FROM selected))
		SELECT EXISTS(SELECT 1 FROM erasure_objects o LEFT JOIN copies c ON c.object_kind=o.object_kind AND c.object_id=o.object_id
			AND c.object_revision=o.object_revision AND c.copy_kind=o.object_kind
			WHERE o.receipt_id=(SELECT receipt_id FROM selected) AND (o.object_kind='atom_event' OR o.object_kind='atom'
			AND o.object_revision=(SELECT max(x.object_revision) FROM erasure_objects x WHERE x.receipt_id=o.receipt_id
			AND x.object_kind='atom' AND x.object_id=o.object_id)) AND c.copy_id IS NULL)
		OR EXISTS(SELECT 1 FROM erasure_atom_redactions m
			LEFT JOIN atoms a ON a.id=m.object_id
			LEFT JOIN events e ON m.copy_kind='atom_event' AND e.id=m.copy_id AND e.atom_revision=m.copy_revision
			LEFT JOIN atom_value_profiles p ON m.copy_kind='atom_profile' AND p.atom_id=m.copy_id
			LEFT JOIN atom_embeddings v ON m.copy_kind='atom_embedding' AND v.atom_id=m.copy_id AND v.generation_id=m.copy_revision
			WHERE EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=(SELECT receipt_id FROM selected)
			AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision) AND (
			m.copy_kind='atom' AND (a.content IS NOT m.marker OR a.provenance IS NOT m.marker) OR
			m.copy_kind='atom_event' AND e.payload IS NOT m.marker OR m.copy_kind='atom_profile' AND p.profile IS NOT m.marker OR
			m.copy_kind='atom_embedding' AND (v.vector IS NULL OR v.vector IS NOT zeroblob(m.payload_bytes)) OR
			m.copy_kind='atom_tag' AND EXISTS(SELECT 1 FROM atom_tags t WHERE t.atom_id=m.copy_id AND t.rowid=m.copy_revision) OR
			m.copy_kind='atom_fts' AND EXISTS(SELECT 1 FROM atom_fts_docsize f WHERE f.id=a.rowid) OR
			m.copy_kind='atom_legacy_fts' AND EXISTS(SELECT 1 FROM legacy_atom_fts_docsize f WHERE f.id=a.rowid)))`,
		validate: erasureAtomVectorSeals, advancesEpoch: erasureAtomEpochAdvanced,
		size: erasureAtomPayloadSize, seal: erasureAtomPayloadSeal, redact: erasureAtomPayloadRedact,
	}
}

func erasureAtomEpochAdvanced(ctx context.Context, tx *sql.Tx, key erasureGCItem) (bool, error) {
	if key.CopyKind != "atom" {
		return false, nil
	}
	var advanced bool
	err := tx.QueryRowContext(ctx, `SELECT authorization_model='scope-policy-v1' FROM atoms WHERE id=? AND revision=?`, key.CopyID, key.CopyRevision).Scan(&advanced)
	return advanced, err
}

// Native vec0 tables have generation-specific names. Verify their retained
// metadata mapping in bounded generation groups, only after both admissions.
func erasureAtomVectorSeals(ctx context.Context, tx *sql.Tx, receipt string) error {
	var last int64
	for {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT m.copy_revision FROM erasure_atom_redactions m
		JOIN erasure_objects o ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision
		WHERE o.receipt_id=? AND m.copy_kind='atom_vec' AND m.copy_revision>? ORDER BY m.copy_revision LIMIT 128`, receipt, last)
		if err != nil {
			return err
		}
		generations := []int64{}
		for rows.Next() {
			var generation int64
			if err = rows.Scan(&generation); err != nil {
				rows.Close()
				return err
			}
			generations = append(generations, generation)
		}
		err = rows.Err()
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		for _, generation := range generations {
			var invalid bool
			query := fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions m
			JOIN erasure_objects o ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision
			LEFT JOIN atom_vec_rows r ON r.atom_id=m.copy_id AND r.generation_id=m.copy_revision
			WHERE o.receipt_id=? AND m.copy_kind='atom_vec' AND m.copy_revision=?
			AND (r.vec_rowid IS NULL OR EXISTS(SELECT 1 FROM %s v WHERE v.rowid=r.vec_rowid)))`, vecTable(generation))
			if err = tx.QueryRowContext(ctx, query, receipt, generation).Scan(&invalid); err != nil {
				return err
			}
			if invalid {
				return domain.Fail("policy_rejected", "vector redaction is incomplete")
			}
			last = generation
		}
		if len(generations) < erasureGCRows {
			return nil
		}
	}
}

func erasureAtomPayloadSize(ctx context.Context, tx *sql.Tx, key erasureGCItem, size *int64) error {
	var query string
	args := []any{key.CopyID, key.CopyRevision}
	switch key.CopyKind {
	case "atom":
		query = `SELECT length(CAST(content AS BLOB))+length(CAST(provenance AS BLOB)) FROM atoms WHERE id=? AND revision=?`
	case "atom_event":
		query = `SELECT length(CAST(payload AS BLOB)) FROM events WHERE id=? AND atom_revision=?`
	case "atom_profile":
		query = `SELECT length(CAST(profile AS BLOB)) FROM atom_value_profiles p JOIN atoms a ON a.id=p.atom_id WHERE p.atom_id=? AND a.revision=?`
	case "atom_tag":
		query = `SELECT length(CAST(tag AS BLOB)) FROM atom_tags WHERE atom_id=? AND rowid=?`
	case "atom_embedding":
		query = `SELECT length(vector) FROM atom_embeddings WHERE atom_id=? AND generation_id=?`
	case "atom_vec":
		query = fmt.Sprintf(`SELECT coalesce((SELECT length(v.embedding) FROM atom_vec_rows r JOIN %s v ON v.rowid=r.vec_rowid
			WHERE r.atom_id=? AND r.generation_id=?),0)`, vecTable(key.CopyRevision))
	case "atom_fts", "atom_legacy_fts":
		table := "atom_fts_docsize"
		if key.CopyKind == "atom_legacy_fts" {
			table = "legacy_atom_fts_docsize"
		}
		query = `SELECT CASE WHEN EXISTS(SELECT 1 FROM ` + table + ` f WHERE f.id=a.rowid)
			THEN length(CAST(content_folded AS BLOB)) ELSE 0 END FROM atoms a WHERE id=? AND revision=?`
	default:
		return erasureNotFound()
	}
	return tx.QueryRowContext(ctx, query, args...).Scan(size)
}

func erasureAtomPayloadSeal(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem, size int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_atom_redactions
		(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,payload_bytes,redacted_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		receipt.ReceiptID, key.Kind, key.ID, key.Revision, key.CopyKind, key.CopyID, key.CopyRevision, size,
		max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
	return err
}

func erasureAtomPayloadRedact(ctx context.Context, tx *sql.Tx, key erasureGCItem) error {
	marker := `(SELECT marker FROM erasure_atom_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)`
	args := []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	var query string
	switch key.CopyKind {
	case "atom":
		query = `UPDATE atoms SET content=` + marker + `,provenance=` + marker + ` WHERE id=? AND revision=?`
		args = []any{key.CopyKind, key.CopyID, key.CopyRevision, key.CopyKind, key.CopyID, key.CopyRevision, key.CopyID, key.CopyRevision}
	case "atom_event":
		query = `UPDATE events SET payload=` + marker + ` WHERE id=? AND atom_revision=?`
	case "atom_profile":
		query = `UPDATE atom_value_profiles SET profile=` + marker + ` WHERE atom_id=? AND ?=(SELECT revision FROM atoms WHERE id=atom_id)`
	case "atom_tag":
		query = `DELETE FROM atom_tags WHERE atom_id=? AND rowid=?`
		args = []any{key.CopyID, key.CopyRevision}
	case "atom_embedding":
		query = `UPDATE atom_embeddings SET vector=zeroblob(length(vector)) WHERE atom_id=? AND generation_id=?`
		args = []any{key.CopyID, key.CopyRevision}
	case "atom_vec":
		query = fmt.Sprintf(`DELETE FROM %s WHERE rowid=(SELECT vec_rowid FROM atom_vec_rows WHERE atom_id=? AND generation_id=?)`, vecTable(key.CopyRevision))
		args = []any{key.CopyID, key.CopyRevision}
	case "atom_fts", "atom_legacy_fts":
		table := "atom_fts"
		if key.CopyKind == "atom_legacy_fts" {
			table = "legacy_atom_fts"
		}
		query = `INSERT INTO ` + table + `(` + table + `,rowid,content_folded) SELECT 'delete',a.rowid,a.content_folded
			FROM atoms a WHERE id=? AND revision=? AND EXISTS(SELECT 1 FROM ` + table + `_docsize f WHERE f.id=a.rowid)`
		args = []any{key.CopyID, key.CopyRevision}
	default:
		return erasureNotFound()
	}
	updated, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := updated.RowsAffected()
	if err == nil && key.CopyKind != "atom_vec" && key.CopyKind != "atom_fts" && key.CopyKind != "atom_legacy_fts" && count != 1 {
		return erasureNotFound()
	}
	return err
}
