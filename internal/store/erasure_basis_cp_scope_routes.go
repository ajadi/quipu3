package store

import (
	"context"
	"database/sql/driver"
	"io"
	"slices"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func erasureBasisCPScopeOwnerTable(table string) bool {
	for _, prefix := range []string{"working_context", "procedure"} {
		for _, suffix := range []string{"headers", "refs", "pending"} {
			if table == "erasure_basis_"+prefix+"_scope_"+suffix {
				return true
			}
		}
	}
	return false
}
func erasureBasisCPScopeParticipant(table string) bool {
	return table == "working_context_records" || table == "procedure_records" || erasureBasisCPScopeOwnerTable(table) || table == "erasure_basis_working_context_scope_state" || table == "erasure_basis_procedure_scope_state"
}

// Authenticate the complete compiled 079 layout. Physical rows route to their
// native CP record owner; the bootstrap state remains unsupported for publication.
func (o *erasureBasisMutationObserver) prepareCPScopeProjectionRoutes(conn *sqlite3.SQLiteConn) error {
	catalog, err := cutoverExpectedBaseCatalog(o.ctx, 79)
	if err != nil {
		return err
	}
	names := []string{}
	for name, object := range catalog {
		if strings.HasPrefix(name, "erasure_basis_working_context_scope_") || strings.HasPrefix(name, "erasure_basis_procedure_scope_") {
			if len(object.SQL) > 65536 {
				return errErasureBasisMutationUnsupported
			}
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) != 28 {
		return errErasureBasisMutationUnsupported
	} // eight tables, two indexes, eighteen triggers
	present := 0
	for _, name := range names {
		expected := catalog[name]
		rows, e := conn.Query(`SELECT type,tbl_name,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB))<=65536 THEN sql END FROM main.sqlite_schema WHERE name=? LIMIT 2`, []driver.Value{name})
		if e != nil {
			return e
		}
		values := make([]driver.Value, 3)
		e = rows.Next(values)
		if e == io.EOF {
			if e = rows.Close(); e != nil {
				return e
			}
			continue
		}
		if e != nil {
			rows.Close()
			return e
		}
		if values[0] != expected.Kind || values[1] != expected.Table || values[2] != expected.SQL {
			rows.Close()
			return errErasureBasisMutationUnsupported
		}
		e = rows.Next(make([]driver.Value, 3))
		closeErr := rows.Close()
		if e != io.EOF || closeErr != nil {
			return errErasureBasisMutationUnsupported
		}
		present++
	}
	rows, err := conn.Query("PRAGMA user_version", nil)
	if err != nil {
		return err
	}
	version := make([]driver.Value, 1)
	err = rows.Next(version)
	closeErr := rows.Close()
	v, ok := version[0].(int64)
	if err != nil || closeErr != nil || !ok || v < 0 {
		return errErasureBasisMutationUnsupported
	}
	if present == 0 && v < 79 {
		return o.ctx.Err()
	}
	if present != len(names) {
		return errErasureBasisMutationUnsupported
	}
	// Refuse additional or changed triggers on any participant. Matching the
	// twenty-eight expected names alone would miss a trigger injecting side effects.
	rows, err = conn.Query(`SELECT name,tbl_name,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB))<=65536 THEN sql END FROM main.sqlite_schema WHERE type='trigger' AND tbl_name IN ('working_context_records','procedure_records','erasure_basis_working_context_scope_headers','erasure_basis_working_context_scope_refs','erasure_basis_working_context_scope_pending','erasure_basis_working_context_scope_state','erasure_basis_procedure_scope_headers','erasure_basis_procedure_scope_refs','erasure_basis_procedure_scope_pending','erasure_basis_procedure_scope_state') LIMIT ?`, []driver.Value{int64(cutoverMaxSchemaObjects + 1)})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for {
		values := make([]driver.Value, 3)
		e := rows.Next(values)
		if e == io.EOF {
			break
		}
		if e != nil {
			rows.Close()
			return e
		}
		name, ok := values[0].(string)
		expected, found := catalog[name]
		if !ok || len(name) > 256 || len(seen) >= cutoverMaxSchemaObjects || seen[name] || !found || expected.Kind != "trigger" || values[1] != expected.Table || values[2] != expected.SQL {
			rows.Close()
			return errErasureBasisMutationUnsupported
		}
		seen[name] = true
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for name, expected := range catalog {
		if expected.Kind == "trigger" && erasureBasisCPScopeParticipant(expected.Table) && !seen[name] {
			return errErasureBasisMutationUnsupported
		}
	}
	for _, c := range []erasureBasisCPConfig{erasureBasisCPWorkingContext, erasureBasisCPProcedure} {
		for _, suffix := range []string{"headers", "refs", "pending"} {
			table := "erasure_basis_" + c.prefix + "_scope_" + suffix
			o.positions[table] = []int{0}
			o.owners[table] = c.prefix + "_records"
		}
	}
	return o.ctx.Err()
}

// Require exact final projection for every touched native/physical owner. Reads
// share one aggregate reservation; no repair or catalog DML happens here.
func (p *erasureBasisPublication) validateCPScopeMutations(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) error {
	if p == nil || p.observer == nil || admit == nil {
		return errErasureBasisPublication
	}
	if err := p.observer.Err(); err != nil {
		return err
	}
	observed := len(p.observer.rows)
	var usedRows, usedBytes int64
	for _, c := range []erasureBasisCPConfig{erasureBasisCPWorkingContext, erasureBasisCPProcedure} {
		ids := map[string]bool{}
		for _, m := range p.observer.rows {
			if m.Family != c.prefix+"_records" {
				continue
			}
			for _, key := range []string{m.OldKey, m.NewKey} {
				if key == "" {
					continue
				}
				parts, err := decodeErasureBasisNativeKey(p.ctx, m.Family, key)
				if err != nil || len(parts) != 1 {
					return errErasureBasisMutationUnsupported
				}
				id, ok := parts[0].(string)
				if !ok {
					return errErasureBasisMutationUnsupported
				}
				ids[id] = true
			}
		}
		ordered := make([]string, 0, len(ids))
		for id := range ids {
			ordered = append(ordered, id)
		}
		slices.Sort(ordered)
		d := cpScopeProjection{ctx: p.ctx, exec: p.exec, c: c, maxRows: int64(p.observer.maxRows), maxBytes: int64(p.observer.maxBytes), usedRows: usedRows, usedBytes: usedBytes, admit: admit}
		for _, id := range ordered {
			var dirty int64
			if err := p.exec.QueryRowContext(p.ctx, "SELECT count(*) FROM "+d.table("pending")+" WHERE "+c.id+"=?", id).Scan(&dirty); err != nil {
				return err
			}
			if dirty != 0 {
				return errErasureBasisSourceProjection
			}
			n, err := d.native(id)
			if err != nil {
				return err
			}
			absent, err := d.check(id, n)
			if err != nil {
				return err
			}
			if absent && n.exists {
				return errErasureBasisSourceProjection
			}
		}
		usedRows, usedBytes = d.usedRows, d.usedBytes
	}
	if err := p.observer.Err(); err != nil {
		return err
	}
	if len(p.observer.rows) != observed {
		return errErasureBasisPublication
	}
	return p.ctx.Err()
}
