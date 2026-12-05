package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The queue's native identity trigger makes sources immutable. Its only source
// writers are admission and terminal cleanup, both already under the existing
// authority fence. This projection adds no authority and retains no JSON in the
// preupdate callback. It is deliberately not installed into a complete registry.
type erasureBasisMaintenanceSourcePlan struct {
	jobID   string
	sources []maintenance.Source
}

// Admission covers the complete normalized candidate BEFORE the first DML,
// including cleanup. The caller has already admitted the original native row.
func erasureBasisPrepareMaintenanceSources(ctx context.Context, admission scopepolicy.Admission, j maintenanceRow, action string) (erasureBasisMaintenanceSourcePlan, error) {
	var zero erasureBasisMaintenanceSourcePlan
	if domain.ValidateID(j.ID) != nil || len(j.Sources) < 2 || len(j.Sources) > 4096 || (action != "insert" && action != "delete") {
		return zero, errErasureBasisSourceProjection
	}
	var sources []maintenance.Source
	if json.Unmarshal([]byte(j.Sources), &sources) != nil || len(sources) > 32 {
		return zero, errErasureBasisSourceProjection
	}
	for i, source := range sources {
		if domain.ValidateID(source.ID) != nil || source.Revision < 1 ||
			(source.Kind != "atom" && source.Kind != "evidence" && source.Kind != "assertion" && source.Kind != "temporal" && source.Kind != "knowledge") ||
			(i > 0 && (sources[i-1].Kind > source.Kind || (sources[i-1].Kind == source.Kind && sources[i-1].ID >= source.ID))) {
			return zero, errErasureBasisSourceProjection
		}
	}
	if maintenanceJSON(sources) != j.Sources {
		return zero, errErasureBasisSourceProjection
	}
	if err := admitAuthorization(ctx, admission, struct {
		Action  string               `json:"action"`
		JobID   string               `json:"job_id"`
		Sources []maintenance.Source `json:"sources"`
	}{"maintenance_source_projection_" + action, j.ID, sources}); err != nil {
		return zero, err
	}
	return erasureBasisMaintenanceSourcePlan{jobID: j.ID, sources: sources}, nil
}

func (plan erasureBasisMaintenanceSourcePlan) insert(ctx context.Context, tx *sql.Tx) error {
	for _, source := range plan.sources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_basis_maintenance_sources(job_id,source_kind,source_id,source_revision) VALUES(?,?,?,?)`, plan.jobID, source.Kind, source.ID, source.Revision); err != nil {
			return err
		}
	}
	return nil
}

// Delete is by the same admitted native job identity, not by supplied parents.
// An inconsistent projection refuses cleanup; rollback preserves
// both the job and its old normalized source image.
func (plan erasureBasisMaintenanceSourcePlan) remove(ctx context.Context, tx *sql.Tx) error {
	for _, source := range plan.sources {
		result, err := tx.ExecContext(ctx, `DELETE FROM erasure_basis_maintenance_sources WHERE job_id=? AND source_kind=? AND source_id=? AND source_revision=?`, plan.jobID, source.Kind, source.ID, source.Revision)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errErasureBasisSourceProjection
		}
	}
	var remains bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_maintenance_sources WHERE job_id=?)`, plan.jobID).Scan(&remains); err != nil {
		return err
	}
	if remains {
		return errErasureBasisSourceProjection
	}
	return nil
}

// Upgrade compatibility is local to this bounded cleanup job. An entirely
// absent image is derived from the retained immutable source row and admitted
// before its first insert. Existing partial or conflicting images are never
// silently repaired. This is not historical authority or registry enrollment.
func (plan erasureBasisMaintenanceSourcePlan) ensureForCleanup(ctx context.Context, tx *sql.Tx, admission scopepolicy.Admission, row maintenanceRow) error {
	var present bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_maintenance_sources WHERE job_id=?)`, plan.jobID).Scan(&present); err != nil {
		return err
	}
	if present || len(plan.sources) == 0 {
		return nil
	}
	admitted, err := erasureBasisPrepareMaintenanceSources(ctx, admission, row, "insert")
	if err != nil {
		return err
	}
	return admitted.insert(ctx, tx)
}
