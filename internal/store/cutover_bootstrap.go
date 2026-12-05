package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// bootstrapCutoverSchema installs the prebound identity into an empty database;
// it never replaces an existing identity or resumes an already installed schema.
// This private schema primitive supplies NO filesystem ownership or authority.
// Its caller must durably cross target_admission_started, acquire chosen-Core
// ownership, and only then open SQLite. Recovery verifies existing schema/seals
// separately; absence of a target never reopens the rollback direction.
func bootstrapCutoverSchema(ctx context.Context, db *sql.DB, targetCoreID string, admission scopepolicy.Admission) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil || !canonicalCutoverID(targetCoreID) {
		return domain.Invalid("empty cutover target and canonical Core identity are required")
	}
	if admission == nil {
		return domain.Fail("policy_rejected", "cutover bootstrap admission is required")
	}
	// All variable durable metadata is admitted before beginning DDL. Strings
	// are copied into a fresh JSON snapshot; a callback cannot change the chosen
	// identity, built-in SQL, or checksums used by the transaction.
	checksums := make([]string, len(migrations))
	for i, step := range migrations {
		checksums[i] = step.checksum
	}
	payload, err := json.Marshal(struct {
		Kind          string   `json:"kind"`
		CoreID        string   `json:"core_id"`
		ApplicationID int      `json:"application_id"`
		SchemaVersion int      `json:"schema_version"`
		Checksums     []string `json:"migration_checksums"`
	}{"cutover_schema_bootstrap", targetCoreID, ApplicationID, len(migrations), checksums})
	if err != nil || len(payload) > domain.MaxContentBytes {
		return cutoverBootstrapError(ctx)
	}
	if err = admission(ctx, payload); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return domain.Fail("policy_rejected", "cutover bootstrap admission rejected")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return cutoverBootstrapError(ctx)
	}
	defer tx.Rollback()
	var app, version, objects, foreignKeys int
	if tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil ||
		tx.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys) != nil ||
		tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema").Scan(&objects) != nil {
		return cutoverBootstrapError(ctx)
	}
	if app != 0 || version != 0 || objects != 0 || foreignKeys != 1 {
		return domain.Fail("incompatible_schema", "cutover bootstrap requires an empty unmarked database with foreign keys enabled")
	}
	if err = applyMigrationSteps(ctx, tx, len(migrations), migrations, targetCoreID); err != nil {
		return cutoverBootstrapError(ctx)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		// An error is not a proof that a target never existed. The outer journal
		// has already selected forward recovery before this primitive is called.
		return cutoverBootstrapError(ctx)
	}
	return nil
}

func cutoverBootstrapError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return domain.Fail("storage_error", "cutover target schema initialization failed")
}
