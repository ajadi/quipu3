package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type erasureBasisProcedureEnvironmentPlan struct {
	CandidateID string                      `json:"candidate_id"`
	Revision    int                         `json:"revision"`
	Environment domain.ProcedureEnvironment `json:"environment"`
}

func erasureBasisPrepareProcedureEnvironment(ctx context.Context, admission scopepolicy.Admission, id string, revision int, environment domain.ProcedureEnvironment) (erasureBasisProcedureEnvironmentPlan, error) {
	plan := erasureBasisProcedureEnvironmentPlan{id, revision, environment}
	if domain.ValidateID(id) != nil || revision < 1 || revision > 32 || !strings.HasPrefix(environment.Project, "project:") || len(environment.Project) > 256 || !scopepolicy.ScopeID(environment.Project) || environment.Revision < 1 || environment.Revision > domain.MaxProcedureEnvironmentRevision {
		return erasureBasisProcedureEnvironmentPlan{}, errErasureBasisSourceProjection
	}
	if err := admitAuthorization(ctx, admission, struct {
		Action     string                               `json:"action"`
		Projection erasureBasisProcedureEnvironmentPlan `json:"projection"`
	}{"procedure_environment_projection_insert", plan}); err != nil {
		return erasureBasisProcedureEnvironmentPlan{}, err
	}
	return plan, nil
}

func (plan erasureBasisProcedureEnvironmentPlan) insert(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_basis_procedure_environment_sources(candidate_id,revision,project,environment_revision) VALUES(?,?,?,?)`, plan.CandidateID, plan.Revision, plan.Environment.Project, plan.Environment.Revision)
	return err
}
