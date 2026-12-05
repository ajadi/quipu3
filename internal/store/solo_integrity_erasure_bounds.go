package store

import (
	"context"
	"database/sql"
)

// This is an allocation gate, not semantic proof. The next sealed closure is
// frozen in the read-only artifact; EXISTS reads scalar byte lengths without
// hydrating its potentially corrupt text into the confined Go worker. Closure
// streaming still requires its separate resumable row budget.
func soloIntegrityErasureTextPreflight(ctx context.Context, conn *sql.Conn, after int64) error {
	var oversized bool
	err := conn.QueryRowContext(ctx, `WITH next AS (
 SELECT receipt_id FROM erasure_receipts WHERE sequence>? ORDER BY sequence LIMIT 1
)
SELECT
 EXISTS(SELECT 1 FROM erasure_receipts r JOIN next n ON n.receipt_id=r.receipt_id WHERE
  length(CAST(r.core_id AS BLOB))>36 OR length(CAST(r.receipt_id AS BLOB))>36 OR
  length(CAST(r.command_id AS BLOB))>36 OR length(CAST(r.policy_id AS BLOB))>64 OR
  length(CAST(r.principal AS BLOB))>512 OR length(CAST(r.command_fingerprint AS BLOB))>64 OR
  length(CAST(r.closure_fingerprint AS BLOB))>64) OR
 EXISTS(SELECT 1 FROM erasure_objects o JOIN next n ON n.receipt_id=o.receipt_id WHERE
  length(CAST(o.object_kind AS BLOB))>48 OR length(CAST(o.object_id AS BLOB))>256 OR
  length(CAST(o.binding_hash AS BLOB))>64) OR
 EXISTS(SELECT 1 FROM erasure_edges e JOIN next n ON n.receipt_id=e.receipt_id WHERE
  length(CAST(e.parent_kind AS BLOB))>48 OR length(CAST(e.parent_id AS BLOB))>256 OR
  length(CAST(e.child_kind AS BLOB))>48 OR length(CAST(e.child_id AS BLOB))>256) OR
 EXISTS(SELECT 1 FROM erasure_authorities a JOIN next n ON n.receipt_id=a.receipt_id WHERE
  length(CAST(a.subject_kind AS BLOB))>48 OR length(CAST(a.subject_id AS BLOB))>36 OR
  length(CAST(a.memberships AS BLOB))>16384 OR length(CAST(a.binding_hash AS BLOB))>64) OR
 EXISTS(SELECT 1 FROM erasure_source_roots r JOIN next n ON n.receipt_id=r.receipt_id WHERE
  length(CAST(r.source_receipt_id AS BLOB))>36) OR
 EXISTS(SELECT 1 FROM erasure_atom_roots r JOIN next n ON n.receipt_id=r.receipt_id WHERE
  length(CAST(r.atom_id AS BLOB))>36) OR
 EXISTS(SELECT 1 FROM erasure_working_context_roots r JOIN next n ON n.receipt_id=r.receipt_id WHERE
  length(CAST(r.context_id AS BLOB))>36) OR
 EXISTS(SELECT 1 FROM erasure_procedure_roots r JOIN next n ON n.receipt_id=r.receipt_id WHERE
  length(CAST(r.candidate_id AS BLOB))>36)`, after).Scan(&oversized)
	if err != nil {
		return err
	}
	if oversized {
		return soloIntegrityScanFailure()
	}
	return nil
}
