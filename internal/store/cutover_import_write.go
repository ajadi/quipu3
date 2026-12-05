package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// importCutoverPlan never commits the caller's transaction. Its reserved
// checkpoint proves only atomic canonical import, not deny enforcement, source
// fencing, regenerated vectors, configuration publication, or completed apply.
func importCutoverPlan(ctx context.Context, tx *sql.Tx, proposed *cutoverImportPlan, admission scopepolicy.Admission) (cutoverImportResult, error) {
	var zero cutoverImportResult
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || proposed == nil || admission == nil {
		return zero, domain.Fail("policy_rejected", "private import requires a transaction, frozen plan and admission")
	}
	digest, err := cutoverImportDigest(ctx, proposed)
	if err != nil {
		return zero, err
	}
	if digest != proposed.digest {
		return zero, domain.Fail("not_available", "cutover import plan changed")
	}
	// Clone before callbacks, so an admission closure cannot rewrite final rows.
	p := &cutoverImportPlan{run: proposed.run, sourcePlanDigest: proposed.sourcePlanDigest, adoptionDigest: proposed.adoptionDigest, policyDigest: proposed.policyDigest, digest: digest}
	for _, group := range []struct {
		from []cutoverRow
		to   *[]cutoverRow
	}{{proposed.rows, &p.rows}, {proposed.audit, &p.audit}, {proposed.evidence, &p.evidence}} {
		for _, row := range group.from {
			*group.to = append(*group.to, cloneCutoverRow(row))
		}
	}
	result := cutoverImportResult{RunID: p.run.RunID, TargetCoreID: p.run.TargetCoreID, Digest: digest}
	for _, row := range p.rows {
		if row.Table == "atoms" {
			result.Objects++
		}
		if row.Table == "embedding_generations" {
			result.Generations++
		}
	}
	if err = cutoverImportSchema(ctx, tx, p.run.TargetCoreID); err != nil {
		return zero, err
	}
	if err = cutoverImportNoIntakeActivity(ctx, tx); err != nil {
		return zero, err
	}
	current, err := cutoverImportReadEvidence(ctx, tx)
	if err != nil {
		return zero, err
	}
	if len(current) != 0 {
		if err = cutoverImportReplay(ctx, p, current); err != nil {
			return zero, err
		}
		result.Replayed = true
		return result, nil
	}
	if err = cutoverImportFresh(ctx, tx, p.run.TargetCoreID); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cutover_canonical_import"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			if _, err := tx.ExecContext(context.WithoutCancel(ctx), "ROLLBACK TO cutover_canonical_import"); err != nil {
				tx.Rollback()
				return
			}
			if _, err := tx.ExecContext(context.WithoutCancel(ctx), "RELEASE cutover_canonical_import"); err != nil {
				tx.Rollback()
			}
		}
	}()
	// Final candidate admission includes every native receipt, exact canonical
	// row, and trigger-generated membership audit/binding/epoch before any insert.
	// FTS is authenticated built-in derivation from the admitted atom content.
	for _, rows := range [][]cutoverRow{p.rows, p.audit, p.evidence} {
		for _, row := range rows {
			if err = admitCutoverEvidenceRow(ctx, row, admission); err != nil {
				return zero, err
			}
		}
	}
	// Admission is external code; authenticate the schema again in case its
	// callback changed this transaction before any canonical insertion.
	if err = cutoverImportSchema(ctx, tx, p.run.TargetCoreID); err != nil {
		return zero, err
	}
	if err = cutoverImportFresh(ctx, tx, p.run.TargetCoreID); err != nil {
		return zero, err
	}
	// Table allowlist/order is fixed; no source-derived SQL or disabled triggers.
	for _, table := range []string{"scopes", "scope_registry", "embedding_generations", "atoms", "atom_value_profiles", "atom_tags", "object_guards", "atom_memberships", "events"} {
		for _, row := range p.rows {
			if row.Table != table {
				continue
			}
			columns := cutoverLeafColumns[table]
			if table == "atoms" {
				columns += ",authorization_model"
			}
			if !cutoverExactColumns(row, columns) {
				return zero, cutoverReadError()
			}
			names := strings.Split(columns, ",")
			args := make([]any, len(names))
			for i, name := range names {
				args[i] = row.Values[name]
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO "+table+"("+columns+") VALUES("+strings.TrimSuffix(strings.Repeat("?,", len(names)), ",")+")", args...); err != nil {
				return zero, cutoverEvidenceWriteError(ctx)
			}
		}
	}
	if err = cutoverImportVerifyAudit(ctx, tx, p); err != nil {
		return zero, err
	}
	// All native evidence was admitted before the first canonical row. No further
	// external callbacks may alter the authenticated schema between row inserts.
	if err = writeCutoverEvidence(ctx, tx, p.evidence, cutoverImportAlreadyAdmitted); err != nil {
		return zero, err
	}
	check, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	violated := check.Next()
	checkErr := check.Err()
	check.Close()
	if violated || checkErr != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	if _, err = tx.ExecContext(ctx, "RELEASE cutover_canonical_import"); err != nil {
		return zero, cutoverEvidenceWriteError(ctx)
	}
	complete = true
	return result, nil
}

// Authenticate built-in base definitions before relying on their constraints or
// executing triggers. Additional derived indexes are harmless on read-only replay;
// a first import separately requires no existing canonical data.
func cutoverImportSchema(ctx context.Context, tx *sql.Tx, core string) error {
	var app, version, fk int
	var actualCore string
	var temporary int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_temp_schema").Scan(&temporary) != nil || temporary != 0 {
		return domain.Fail("incompatible_schema", "canonical import requires no temporary schema objects")
	}
	if tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil || tx.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk) != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if app != ApplicationID || version != cutoverTargetSchema || fk != 1 {
		return domain.Fail("incompatible_schema", fmt.Sprintf("canonical import requires schema %d with foreign keys enabled", cutoverTargetSchema))
	}
	referenceDB, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	defer referenceDB.Close()
	conn, err := referenceDB.Conn(ctx)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	defer conn.Close()
	if _, err = applyMigrationRange(ctx, conn, 0, cutoverTargetSchema, migrations[:cutoverTargetSchema]); err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	expected, err := readCutoverSchema(ctx, conn)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema LIMIT ?", cutoverMaxSchemaObjects+1)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	defer rows.Close()
	actual := map[string]cutoverSchemaObject{}
	var schemaBytes int
	for rows.Next() {
		var name string
		var object cutoverSchemaObject
		if rows.Scan(&object.Kind, &name, &object.Table, &object.SQL) != nil || len(actual) >= cutoverMaxSchemaObjects || len(name) > 256 || len(object.Table) > 256 || len(object.SQL) > 65536 {
			return cutoverEvidenceWriteError(ctx)
		}
		schemaBytes += len(name) + len(object.Kind) + len(object.Table) + len(object.SQL)
		if schemaBytes > cutoverMaxExportBytes || len(object.SQL) > cutoverMaxExportBytes {
			return cutoverReadError()
		}
		actual[name] = object
	}
	if rows.Err() != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	for name, object := range expected {
		if actual[name] != object {
			return domain.Fail("incompatible_schema", "canonical import schema differs from built-in migrations")
		}
	}
	// Unknown triggers on base tables could write unadmitted data during import.
	for name, object := range actual {
		if _, known := expected[name]; !known && object.Kind == "trigger" {
			return cutoverReadError()
		}
	}
	var runs int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM cutover_runs").Scan(&runs) != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if runs == 0 && len(actual) != len(expected) {
		return domain.Fail("incompatible_schema", "first canonical import requires the exact built-in schema")
	}
	if tx.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&actualCore) != nil || actualCore != core {
		return cutoverEvidenceWriteError(ctx)
	}
	ledger, err := tx.QueryContext(ctx, "SELECT version,checksum FROM schema_migrations ORDER BY version LIMIT ?", cutoverTargetSchema+1)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	defer ledger.Close()
	i := 0
	for ledger.Next() {
		var v int
		var checksum string
		if i >= cutoverTargetSchema || ledger.Scan(&v, &checksum) != nil || v != i+1 || checksum != migrations[i].checksum {
			return cutoverReadError()
		}
		i++
	}
	if ledger.Err() != nil || i != cutoverTargetSchema {
		return cutoverEvidenceWriteError(ctx)
	}
	return ctx.Err()
}

func cutoverImportFresh(ctx context.Context, tx *sql.Tx, core string) error {
	if err := cutoverImportNoIntakeActivity(ctx, tx); err != nil {
		return err
	}
	for _, table := range cutoverTables {
		switch table.name {
		case "core_metadata", "policy_state", "scope_registry", "authorization_config", "authorization_events":
			continue
		}
		var count int
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table.name).Scan(&count) != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		if count != 0 {
			return domain.Fail("conflict", "canonical import requires a fresh target or an exact completed replay")
		}
	}
	var reserved, epoch int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM scope_registry WHERE scope_id=? AND family='user' AND local_id=?", "user:"+core, core).Scan(&reserved) != nil || reserved != 1 || tx.QueryRowContext(ctx, "SELECT count(*) FROM scope_registry").Scan(&reserved) != nil || reserved != 1 || tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch) != nil || epoch != 2 {
		return cutoverEvidenceWriteError(ctx)
	}
	for _, table := range []string{"authorization_config", "authorization_events"} {
		var count int
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE revision=1 AND configuration=? AND actor='migration:008' AND reason='fail closed until owner configures policy' AND changed_at=0", `{"version":"scope-policy-v1","bindings":[],"grants":[],"denies":[],"promotions":[]}`).Scan(&count) != nil || count != 1 {
			return cutoverEvidenceWriteError(ctx)
		}
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count) != nil || count != 1 {
			return cutoverEvidenceWriteError(ctx)
		}
	}
	return ctx.Err()
}

func cutoverImportNoIntakeActivity(ctx context.Context, tx *sql.Tx) error {
	for _, table := range cutoverActivityTables(cutoverTargetSchema) {
		var count int
		if tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count) != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		if count != 0 {
			return domain.Fail("conflict", "canonical import requires a fresh target or an exact completed replay")
		}
	}
	empty, err := cutoverTargetStateCheckpointEmpty(ctx, tx)
	if err != nil {
		return cutoverEvidenceWriteError(ctx)
	}
	if !empty {
		return domain.Fail("conflict", "canonical import cannot carry processed state")
	}
	return ctx.Err()
}

func cutoverTargetStateCheckpointEmpty(ctx context.Context, tx *sql.Tx) (bool, error) {
	var sequence, horizon int64
	if err := tx.QueryRowContext(ctx, "SELECT sequence,horizon_sequence FROM state_checkpoint WHERE singleton=1").Scan(&sequence, &horizon); err != nil {
		return false, err
	}
	return sequence == 0 && horizon == 0, nil
}

func cutoverImportReadEvidence(ctx context.Context, tx *sql.Tx) ([]cutoverRow, error) {
	var rows []cutoverRow
	var bytes int
	for _, table := range cutoverTables {
		if !isCutoverEvidenceTable(table.name) {
			continue
		}
		found, err := readCutoverTable(ctx, tx, table, cutoverMaxRows-len(rows))
		if err != nil {
			return nil, cutoverEvidenceWriteError(ctx)
		}
		for _, row := range found {
			raw, err := encodeCutoverRow(row)
			bytes += len(raw)
			if err != nil || bytes > cutoverMaxExportBytes {
				return nil, cutoverReadError()
			}
		}
		rows = append(rows, found...)
	}
	return rows, ctx.Err()
}

func cutoverImportReplay(ctx context.Context, p *cutoverImportPlan, current []cutoverRow) error {
	if _, err := validateCutoverEvidence(ctx, current, p.run.TargetCoreID); err != nil {
		return err
	}
	// A later outer apply seal may extend this run; it cannot rewrite its native
	// manifest, recorded decisions, or the reserved import checkpoint ordering.
	current = slices.DeleteFunc(current, func(row cutoverRow) bool {
		return row.Table == "cutover_commits" && cutoverString(row, "run_id") == p.run.RunID && cutoverString(row, "kind") == "apply_seal" && cutoverInt(row, "sequence") == 3
	})
	a, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, current)
	if err != nil {
		return err
	}
	b, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, p.evidence)
	if err != nil {
		return err
	}
	if a != b {
		return domain.Fail("conflict", "existing cutover evidence does not prove this canonical import")
	}
	return nil
}

func cutoverImportVerifyAudit(ctx context.Context, tx *sql.Tx, p *cutoverImportPlan) error {
	for _, tableName := range []string{"legacy_scope_bindings", "membership_events"} {
		var expected []cutoverRow
		for _, row := range p.audit {
			if row.Table == tableName {
				expected = append(expected, row)
			}
		}
		var table cutoverTable
		for _, t := range cutoverTables {
			if t.name == tableName {
				table = t
			}
		}
		actual, err := readCutoverTable(ctx, tx, table, cutoverMaxRows)
		if err != nil {
			return cutoverEvidenceWriteError(ctx)
		}
		a, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, actual)
		if err != nil {
			return err
		}
		b, err := cutoverRowsFingerprint(ctx, cutoverEvidenceDigestFormat, cutoverEvidenceDigestSchema, expected)
		if err != nil || a != b {
			return cutoverReadError()
		}
	}
	want := int64(2)
	for _, row := range p.audit {
		if row.Table == "policy_state" && cutoverInt(row, "epoch") > want {
			want = cutoverInt(row, "epoch")
		}
	}
	var epoch int64
	if tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch) != nil || epoch != want {
		return cutoverEvidenceWriteError(ctx)
	}
	return ctx.Err()
}
