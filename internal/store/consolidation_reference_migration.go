package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
)

// Validate legacy request bytes before SQL projects their immutable identities.
// One retained request at a time keeps the migration's working set bounded.
// This runs inside the same transaction as schema publication and its ledger.
func validateConsolidationReferenceMigration(ctx context.Context, tx *sql.Tx) error {
	for _, kind := range []string{"plan", "selection"} {
		table, column := "consolidation_plans", "consolidation_id"
		if kind == "selection" {
			table, column = "consolidation_selections", "selection_id"
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+column+",request FROM "+table+" ORDER BY principal,"+column)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, raw string
			if err = rows.Scan(&id, &raw); err != nil {
				break
			}
			if kind == "plan" {
				var r consolidation.Request
				if consolidation.Decode([]byte(raw), &r) != nil || consolidation.ValidateRequest(r, true) != nil || r.ID != id {
					err = domain.Fail("incompatible_schema", "retained consolidation request is invalid")
				}
			} else {
				var r consolidation.SelectionRequest
				if consolidation.Decode([]byte(raw), &r) != nil || consolidation.ValidateSelection(r) != nil || r.ID != id {
					err = domain.Fail("incompatible_schema", "retained consolidation selection is invalid")
				}
			}
			if err != nil {
				break
			}
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
