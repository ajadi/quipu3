package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Validate one retained plan at a time, before projecting any identities. The
// migration and its ledger commit together; existing plan bytes stay unchanged.
func validateKnowledgeRebuildReferenceMigration(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT principal,command_id,fingerprint,selector,target_id,target_revision,
	 plan,job_id,plan_digest,proposal_revision,proposal_recorded FROM knowledge_rebuild_plans ORDER BY principal,command_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var row rebuildPlan
		if err = rows.Scan(&row.Principal, &row.Command, &row.Fingerprint, &row.Selector, &row.Target, &row.Revision,
			&row.Plan, &row.Job, &row.Digest, &row.Proposal, &row.Recorded); err != nil {
			return err
		}
		var r domain.KnowledgeRebuild
		if !scopepolicy.Text(row.Principal) || domain.ValidateID(row.Command) != nil || domain.ValidateID(row.Job) != nil ||
			!validSHA256(row.Fingerprint) || row.Digest != rebuildDigest(row) || !json.Valid([]byte(row.Selector)) ||
			len(row.Plan) > 32<<10 || json.Unmarshal([]byte(row.Plan), &r) != nil || len(r.Input) != 0 && string(r.Input) != "null" ||
			row.Proposal.Valid != row.Recorded.Valid || row.Proposal.Valid && (row.Proposal.Int64 != int64(row.Revision)+1 || row.Recorded.Int64 <= 0) {
			return domain.Fail("incompatible_schema", "retained Knowledge rebuild plan is invalid")
		}
		// The queue owns Input. Plans canonically retain only computation metadata.
		r.Input = json.RawMessage("null")
		normalized, normalizeErr := domain.NormalizeKnowledgeRebuild(r)
		normalized.Input = nil
		canonical, _ := json.Marshal(normalized)
		if normalizeErr != nil || string(canonical) != row.Plan || normalized.CommandID != row.Command ||
			normalized.Proposal.KnowledgeID != row.Target || normalized.Proposal.ExpectedRevision != row.Revision {
			return domain.Fail("incompatible_schema", "retained Knowledge rebuild plan is invalid")
		}
	}
	return rows.Err()
}
