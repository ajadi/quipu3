package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type cutoverVectorWriteResult struct {
	PlanDigest, BatchDigest string
	Written, Matched        int
}

// Only an exact current adopted baseline is writable or retryable here. Matching
// rows are compared byte-for-byte, never upserted. This is not terminal replay:
// later content, policy or generation edits cause refusal without overwrite.
func writeCutoverVectors(ctx context.Context, tx *sql.Tx, proposed *cutoverVectorPlan, batch *cutoverVectorBatch, admission scopepolicy.Admission) (cutoverVectorWriteResult, error) {
	var zero cutoverVectorWriteResult
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if tx == nil || admission == nil {
		return zero, cutoverVectorConflict()
	}
	p, err := freezeCutoverVectorPlan(ctx, proposed)
	if err != nil {
		return zero, err
	}
	b, _, err := freezeCutoverVectorBatch(ctx, p, batch)
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cutover_regenerated_vectors"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			rollbackCutoverPolicySavepoint(ctx, tx, "cutover_regenerated_vectors")
		}
	}()
	if err = validateCutoverVectorBaseline(ctx, tx, p); err != nil {
		return zero, err
	}
	if err = admitCutoverVectorBatch(ctx, b, admission); err != nil {
		return zero, err
	}
	// Recheck after every external callback and before the first vector mutation.
	if err = validateCutoverVectorBaseline(ctx, tx, p); err != nil {
		return zero, err
	}
	result := cutoverVectorWriteResult{PlanDigest: p.digest, BatchDigest: b.digest}
	for _, r := range b.rows {
		var distance sql.NullFloat64
		if tx.QueryRowContext(ctx, "SELECT vec_distance_cosine(?,?)", r.Vector, r.Vector).Scan(&distance) != nil {
			return zero, cutoverEvidenceWriteError(ctx)
		}
		if !distance.Valid || math.IsNaN(distance.Float64) || math.IsInf(distance.Float64, 0) || math.Abs(distance.Float64) > 0.00001 {
			return zero, cutoverVectorConflict()
		}
		var existing []byte
		var created int64
		err = tx.QueryRowContext(ctx, "SELECT CASE WHEN length(vector)<=? THEN vector ELSE NULL END,created_at FROM atom_embeddings WHERE atom_id=? AND generation_id=?", domain.MaxContentBytes, r.AtomID, r.Generation.ID).Scan(&existing, &created)
		if err == nil {
			if created != r.CreatedAt || !bytes.Equal(existing, r.Vector) {
				return zero, cutoverVectorConflict()
			}
			result.Matched++
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return zero, cutoverEvidenceWriteError(ctx)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO atom_embeddings(atom_id,generation_id,vector,created_at) VALUES(?,?,?,?)", r.AtomID, r.Generation.ID, r.Vector, r.CreatedAt); err != nil {
			return zero, cutoverEvidenceWriteError(ctx)
		}
		result.Written++
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "RELEASE cutover_regenerated_vectors"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete = true
	return result, nil
}

// The eventual coordinator may use this validation seam before publishing. It
// proves current baseline and every prepared vector, not a durable apply seal.
func validateCutoverVectors(ctx context.Context, tx *sql.Tx, proposed *cutoverVectorPlan, batch *cutoverVectorBatch) error {
	if tx == nil {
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
	if err = validateCutoverVectorBaseline(ctx, tx, p); err != nil {
		return err
	}
	for _, r := range b.rows {
		var blob []byte
		var created int64
		if tx.QueryRowContext(ctx, "SELECT CASE WHEN length(vector)<=? THEN vector ELSE NULL END,created_at FROM atom_embeddings WHERE atom_id=? AND generation_id=?", domain.MaxContentBytes, r.AtomID, r.Generation.ID).Scan(&blob, &created) != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		if !bytes.Equal(blob, r.Vector) || created != r.CreatedAt {
			return cutoverVectorConflict()
		}
	}
	return ctx.Err()
}

func validateCutoverVectorBaseline(ctx context.Context, tx *sql.Tx, p *cutoverVectorPlan) (returnErr error) {
	defer func() {
		if ctx.Err() != nil {
			returnErr = ctx.Err()
		}
	}()
	replayed, epoch, err := cutoverPolicyWriteState(ctx, tx, p.importPlan, p.policy, cutoverPolicyImportEpoch(p.importPlan))
	if err != nil {
		return err
	}
	if !replayed || epoch != cutoverPolicyImportEpoch(p.importPlan)+1 {
		return cutoverVectorConflict()
	}
	var atoms, gens int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM atoms").Scan(&atoms) != nil || atoms != len(p.atoms) || tx.QueryRowContext(ctx, "SELECT count(*) FROM embedding_generations").Scan(&gens) != nil || gens != len(p.generations) {
		return cutoverVectorConflict()
	}
	for _, a := range p.atoms {
		var content, model string
		var revision int64
		if tx.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(content AS BLOB))<=? THEN content ELSE NULL END,revision,authorization_model FROM atoms WHERE id=?", domain.MaxContentBytes, a.ID).Scan(&content, &revision, &model) != nil || content != a.Content || revision != a.Revision || model != scopepolicy.Version {
			return cutoverVectorConflict()
		}
	}
	for _, g := range p.generations {
		durable := cutoverVectorGeneration{ID: g.ID}
		if tx.QueryRowContext(ctx, `SELECT
			CASE WHEN length(CAST(model_id AS BLOB))<=256 THEN model_id ELSE NULL END,
			CASE WHEN length(CAST(model_revision AS BLOB))<=256 THEN model_revision ELSE NULL END,
			dimensions,
			CASE WHEN length(CAST(adapter_version AS BLOB))<=128 THEN adapter_version ELSE NULL END,
			CASE WHEN length(CAST(preparation AS BLOB))<=1024 THEN preparation ELSE NULL END,
			CASE WHEN length(CAST(status AS BLOB))<=8 THEN status ELSE NULL END,created_at
			FROM embedding_generations WHERE id=?`, g.ID).Scan(&durable.Identity.ModelID, &durable.Identity.ModelRevision, &durable.Identity.Dimensions, &durable.Identity.AdapterVersion, &durable.Identity.Preparation, &durable.Status, &durable.CreatedAt) != nil || durable != g {
			return cutoverVectorConflict()
		}
	}
	return ctx.Err()
}
