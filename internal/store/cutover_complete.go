package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The native apply seal proves that the complete imported baseline and regenerated
// vectors passed final checks in the seal transaction. The coordinator must commit
// vectors and seal atomically. The seal does not prove configuration publication.
// The coordinator must bind the exact target
// identity and prepared vector artifact through its protected durable journal.
// In particular it must commit this seal BEFORE publishing the first config.
// A retry reads only immutable evidence: published clients may have edited every
// mutable object, policy and embedding since the successful transaction.
func readCutoverApplySeal(ctx context.Context, tx *sql.Tx, p *cutoverImportPlan) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if tx == nil || p == nil {
		return false, cutoverVectorConflict()
	}
	digest, err := cutoverImportDigest(ctx, p)
	if err != nil {
		return false, err
	}
	if digest != p.digest {
		return false, cutoverVectorConflict()
	}
	want, err := cutoverApplySealRow(p)
	if err != nil {
		return false, err
	}
	if err = cutoverImportSchema(ctx, tx, p.run.TargetCoreID); err != nil {
		return false, err
	}
	rows, err := cutoverImportReadEvidence(ctx, tx)
	if err != nil {
		return false, err
	}
	sealed := false
	for _, row := range rows {
		if row.Table == "cutover_commits" && cutoverString(row, "run_id") == p.run.RunID && cutoverInt(row, "sequence") == 3 {
			a, err := cutoverRowsFingerprint(ctx, 3, 9, []cutoverRow{row})
			b, wantErr := cutoverRowsFingerprint(ctx, 3, 9, []cutoverRow{want})
			if err != nil || wantErr != nil || a != b || sealed {
				return false, cutoverVectorConflict()
			}
			sealed = true
		}
	}
	// This validates every ancestor and every other row, including the reserved
	// import/evidence checkpoints. Missing evidence is never an unsealed import.
	if err = cutoverImportReplay(ctx, p, rows); err != nil {
		return false, err
	}
	return sealed, ctx.Err()
}

func cutoverApplySealRow(p *cutoverImportPlan) (cutoverRow, error) {
	manifest := ""
	for _, row := range p.evidence {
		if cutoverString(row, "run_id") != p.run.RunID {
			continue
		}
		if row.Table == "cutover_commits" && cutoverInt(row, "sequence") >= 3 {
			return cutoverRow{}, cutoverVectorConflict()
		}
		if row.Table == "cutover_runs" {
			if manifest != "" || cutoverString(row, "target_core_id") != p.run.TargetCoreID || cutoverInt(row, "created_at") != p.run.CreatedAt {
				return cutoverRow{}, cutoverVectorConflict()
			}
			manifest = cutoverString(row, "expected_manifest_digest")
		}
	}
	if !cutoverHashValid(manifest) {
		return cutoverRow{}, cutoverVectorConflict()
	}
	// Like the import checkpoints, committed_at uses the frozen logical run
	// timestamp, not an invented wall-clock completion time. The schema requires
	// the native evidence manifest here; the journal separately binds vectors.
	return cutoverRow{Table: "cutover_commits", Values: map[string]any{
		"run_id": p.run.RunID, "sequence": int64(3), "kind": "apply_seal",
		"manifest_digest": manifest, "committed_at": p.run.CreatedAt,
	}}, nil
}

func writeCutoverApplySeal(ctx context.Context, tx *sql.Tx, proposed *cutoverVectorPlan, batch *cutoverVectorBatch, admission scopepolicy.Admission) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if tx == nil || admission == nil {
		return cutoverVectorConflict()
	}
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return err
	}
	b, _, err := freezeCutoverVectorBatch(ctx, p, batch)
	if err != nil {
		return err
	}
	row, err := cutoverApplySealRow(p.importPlan)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cutover_apply_seal"); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			rollbackCutoverPolicySavepoint(ctx, tx, "cutover_apply_seal")
		}
	}()
	if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
		return err
	}
	if err = cutoverVectorAdmit(ctx, struct{ Domain, RunID, PlanDigest, BatchDigest string }{
		"quipu-cutover-final-integrity:1", p.importPlan.run.RunID, p.digest, b.digest,
	}, admission); err != nil {
		return err
	}
	// No external callbacks after this point. Authenticate schema, evidence,
	// policy, rows and derived indexes after all admissions, before insertion.
	sealed, err := readCutoverApplySeal(ctx, tx, p.importPlan)
	if err != nil {
		return err
	}
	if sealed {
		return cutoverVectorConflict() // The coordinator uses immutable replay.
	}
	if err = validateCutoverVectors(ctx, tx, p, b); err != nil {
		return err
	}
	var vectors int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM atom_embeddings").Scan(&vectors) != nil || vectors != len(b.rows) {
		return cutoverVectorConflict()
	}
	if err = validateCutoverCanonicalRows(ctx, tx, p.importPlan); err != nil {
		return err
	}
	if err = validateCutoverFinalIntegrity(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO cutover_commits(run_id,sequence,kind,manifest_digest,committed_at) VALUES(?,3,'apply_seal',?,?)", p.importPlan.run.RunID, row.Values["manifest_digest"], p.importPlan.run.CreatedAt); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "RELEASE cutover_apply_seal"); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	complete = true
	return nil
}

func validateCutoverCanonicalRows(ctx context.Context, tx *sql.Tx, p *cutoverImportPlan) error {
	var actual, expected []cutoverRow
	bytes := 0
	for _, table := range cutoverTables {
		switch table.name {
		case "scopes", "scope_registry", "atoms", "atom_tags", "events", "embedding_generations", "object_guards", "atom_memberships", "legacy_scope_bindings", "membership_events", "project_registry", "embedding_reindex_items", "atom_vec_rows":
		default:
			continue // Native evidence, policy and vectors have separate checks.
		}
		for _, group := range [][]cutoverRow{p.rows, p.audit} {
			for _, row := range group {
				if row.Table == table.name {
					expected = append(expected, row)
				}
			}
		}
		found, err := readCutoverTable(ctx, tx, table, cutoverMaxRows-len(actual))
		if err != nil {
			return err
		}
		for _, row := range found {
			raw, err := encodeCutoverRow(row)
			bytes += len(raw)
			if err != nil || bytes > cutoverMaxExportBytes {
				return cutoverVectorConflict()
			}
		}
		actual = append(actual, found...)
	}
	core := p.run.TargetCoreID
	expected = append(expected, cutoverRow{Table: "scope_registry", Values: map[string]any{"scope_id": "user:" + core, "family": "user", "local_id": core}})
	a, err := cutoverRowsFingerprint(ctx, 3, 9, actual)
	if err != nil {
		return err
	}
	b, err := cutoverRowsFingerprint(ctx, 3, 9, expected)
	if err != nil || a != b {
		return cutoverVectorConflict()
	}
	// Activity intake is deliberately excluded from import. A target that gained
	// any admitted activity before sealing cannot be declared a complete replay.
	for _, table := range cutoverActivityTables(cutoverTargetSchema) {
		var count int64
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		if count != 0 {
			return cutoverVectorConflict()
		}
	}
	empty, err := cutoverTargetStateCheckpointEmpty(ctx, tx)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if !empty {
		return cutoverVectorConflict()
	}
	return ctx.Err()
}

func validateCutoverFinalIntegrity(ctx context.Context, tx *sql.Tx) error {
	var integrity string
	if tx.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity) != nil || integrity != "ok" {
		return cutoverVectorConflict()
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	violated := rows.Next()
	err = rows.Err()
	rows.Close()
	if violated || err != nil {
		return cutoverVectorConflict()
	}
	// rank=1 compares the external content as well as the internal FTS tree.
	// These built-in integrity commands check indexes without rebuilding them.
	for _, table := range []string{"atom_fts", "legacy_atom_fts"} {
		if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"("+table+",rank) VALUES('integrity-check',1)"); err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
	}
	return ctx.Err()
}
