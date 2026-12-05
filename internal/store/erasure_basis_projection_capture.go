package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// Schema 066 adds physical indexes, not new native authority families. Both
// inventories and both old/new mutation identities are covered by their owners.
func erasureBasisProjectionForOwner(owner string) (string, bool) {
	switch owner {
	case "solo_historical_authority":
		return "erasure_basis_solo_authority_objects", true
	case "maintenance_jobs":
		return "erasure_basis_maintenance_sources", true
	case "procedure_versions":
		return "erasure_basis_procedure_environment_sources", true
	}
	return "", false
}

func erasureBasisProjectionEnabled(ctx context.Context, tx erasureBasisReader) (bool, error) {
	var version int
	err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	return version >= 66, err
}

// Only reviewed compiled DDL supplies physical column positions. Existing
// partial layouts fail before observation; absent tables cannot emit callbacks.
func (o *erasureBasisMutationObserver) prepareProjectionRoutes(conn *sqlite3.SQLiteConn) error {
	catalog, err := cutoverExpectedBaseCatalog(o.ctx, 73)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	o.owners = make(map[string]string)
	for _, owner := range []string{"maintenance_jobs", "procedure_versions", "solo_historical_authority"} {
		physical, _ := erasureBasisProjectionForOwner(owner)
		object, ok := catalog[physical]
		if !ok || object.Kind != "table" {
			return errErasureBasisMutationUnsupported
		}
		if _, err = db.ExecContext(o.ctx, object.SQL); err != nil {
			return err
		}
		expected, err := db.QueryContext(o.ctx, "SELECT cid,name,type,pk FROM pragma_table_info(?) ORDER BY cid", physical)
		if err != nil {
			return err
		}
		var layout [][]driver.Value
		var positions []int
		for expected.Next() {
			var cid, pk int64
			var name, kind string
			if err = expected.Scan(&cid, &name, &kind, &pk); err != nil {
				expected.Close()
				return err
			}
			layout = append(layout, []driver.Value{cid, name, kind, pk})
			if name == "job_id" || name == "candidate_id" || name == "revision" || name == "image_kind" || name == "image_id" {
				positions = append(positions, int(cid))
			}
		}
		err = expected.Err()
		expected.Close()
		if err != nil {
			return err
		}
		actual, err := conn.Query("SELECT cid,name,type,pk FROM pragma_table_info(?) ORDER BY cid LIMIT 1025", []driver.Value{physical})
		if err != nil {
			return err
		}
		count := 0
		for {
			row := make([]driver.Value, 4)
			err = actual.Next(row)
			if err == io.EOF {
				break
			}
			if err != nil {
				actual.Close()
				return err
			}
			if count >= len(layout) || !slices.Equal(row, layout[count]) {
				actual.Close()
				return errErasureBasisMutationUnsupported
			}
			count++
		}
		if err = actual.Close(); err != nil {
			return err
		}
		if count != 0 && count != len(layout) {
			return errErasureBasisMutationUnsupported
		}
		o.positions[physical] = positions
		o.owners[physical] = owner
	}
	return nil
}

func erasureBasisCheckMaintenanceProjection(ctx context.Context, tx erasureBasisReader, id string, sources []maintenance.Source) error {
	enabled, err := erasureBasisProjectionEnabled(ctx, tx)
	if err != nil || !enabled {
		return err
	}
	var count, size int
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(source_kind AS BLOB)),length(CAST(source_id AS BLOB)))),0) FROM erasure_basis_maintenance_sources WHERE job_id=?`, id).Scan(&count, &size)
	if err != nil {
		return err
	}
	if count != len(sources) || count > 32 || size > 36 {
		return errErasureBasisSourceProjection
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_kind,source_id,source_revision FROM erasure_basis_maintenance_sources WHERE job_id=? ORDER BY source_kind COLLATE BINARY,source_id COLLATE BINARY,source_revision`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var source maintenance.Source
		if err = rows.Scan(&source.Kind, &source.ID, &source.Revision); err != nil {
			return err
		}
		if i >= len(sources) || source != sources[i] {
			return errErasureBasisSourceProjection
		}
		i++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if i != len(sources) {
		return errErasureBasisSourceProjection
	}
	return nil
}

// The version FK is structural membership, not a reconstructed historical
// commitment. The caller must also compare this image with an available body
// whose SHA matches the immutable version commitment; two lost bodies refuse.
func erasureBasisCheckProcedureProjection(ctx context.Context, tx erasureBasisReader, id string, rev int64, want domain.ProcedureEnvironment) error {
	enabled, err := erasureBasisProjectionEnabled(ctx, tx)
	if err != nil || !enabled {
		return err
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(project AS BLOB))),0) FROM erasure_basis_procedure_environment_sources WHERE candidate_id=? AND revision=?`, 256, id, rev); err != nil {
		return err
	}
	var got domain.ProcedureEnvironment
	if err = tx.QueryRowContext(ctx, `SELECT project,environment_revision FROM erasure_basis_procedure_environment_sources WHERE candidate_id=? AND revision=?`, id, rev).Scan(&got.Project, &got.Revision); err != nil {
		return err
	}
	if got != want {
		return errErasureBasisSourceProjection
	}
	return nil
}

func erasureBasisProjectionEnvironmentEdge(ctx context.Context, tx erasureBasisReader, edges *[]erasureBasisSourceRelation, environment domain.ProcedureEnvironment) error {
	var principal, command string
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)))),0) FROM procedure_environment_commands WHERE project=? AND revision=?`, 1024, environment.Project, environment.Revision); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT principal,command_id FROM procedure_environment_commands WHERE project=? AND revision=?`, environment.Project, environment.Revision).Scan(&principal, &command); err != nil {
		return err
	}
	if len(principal) < 1 || utf8.RuneCountInString(principal) > 256 || domain.ValidateID(command) != nil {
		return errErasureBasisContextProcedure
	}
	return erasureBasisCPAdd(ctx, edges, "environment", "procedure_environment_commands", int64(environment.Revision), principal, command)
}
