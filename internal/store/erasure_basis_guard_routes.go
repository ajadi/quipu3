package store

import (
	"context"
	"database/sql/driver"
	"io"
	"slices"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func erasureBasisGuardOwnerTable(table string) bool {
	switch table {
	case "erasure_basis_guard_projection", "erasure_basis_guard_references", "erasure_basis_guard_pending":
		return true
	}
	return false
}

// Authenticate the complete compiled 075 layout before permitting its physical
// owner routes. This is deliberately not an exclusion: every physical mutation
// produces an object_guards identity. The bootstrap singleton remains unknown.
func (o *erasureBasisMutationObserver) prepareGuardProjectionRoutes(conn *sqlite3.SQLiteConn) error {
	catalog, err := cutoverExpectedBaseCatalog(o.ctx, 75)
	if err != nil {
		return err
	}
	names := []string{}
	for name, object := range catalog {
		if erasureBasisGuardOwnerTable(name) || name == "erasure_basis_guard_state" || name == "erasure_basis_guard_references_reverse" || strings.HasPrefix(name, "guard_pending_") {
			if len(object.SQL) > 65536 {
				return errErasureBasisMutationUnsupported
			}
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) != 17 {
		return errErasureBasisMutationUnsupported
	} // four tables, one index, twelve triggers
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
	if present == 0 && v < 75 {
		return o.ctx.Err()
	}
	if present != len(names) {
		return errErasureBasisMutationUnsupported
	}
	// Refuse additional or changed triggers on any participant. Matching the
	// seventeen expected names alone would miss a trigger injecting side effects.
	rows, err = conn.Query(`SELECT name,tbl_name,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB))<=65536 THEN sql END FROM main.sqlite_schema WHERE type='trigger' AND tbl_name IN ('atoms','object_guards','erasure_basis_guard_projection','erasure_basis_guard_references','erasure_basis_guard_pending','erasure_basis_guard_state') LIMIT ?`, []driver.Value{int64(cutoverMaxSchemaObjects + 1)})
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
		if expected.Kind == "trigger" && (expected.Table == "atoms" || expected.Table == "object_guards" || erasureBasisGuardOwnerTable(expected.Table) || expected.Table == "erasure_basis_guard_state") && !seen[name] {
			return errErasureBasisMutationUnsupported
		}
	}
	for _, table := range []string{"erasure_basis_guard_projection", "erasure_basis_guard_references", "erasure_basis_guard_pending"} {
		// Exact compiled CREATE TABLE above authenticates column zero owner_atom_id.
		o.positions[table] = []int{0}
		o.owners[table] = "object_guards"
	}
	o.guardProjection = true
	return o.ctx.Err()
}

// Called before catalog DML. Authenticate exact touched owners against native
// canonical bytes, with one aggregate budget and admission before hydration.
// Never repair here: failed/incomplete native maintenance refuses publication.
func (p *erasureBasisPublication) validateGuardProjectionMutations(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) error {
	if p == nil || p.observer == nil || admit == nil {
		return errErasureBasisPublication
	}
	if err := p.observer.Err(); err != nil {
		return err
	}
	if !p.observer.guardProjection {
		return p.observer.Err()
	}
	observed := len(p.observer.rows)
	ids := make(map[string]bool)
	for _, m := range p.observer.rows {
		if m.Family != "object_guards" {
			continue
		}
		for _, key := range []string{m.OldKey, m.NewKey} {
			if key == "" {
				continue
			}
			parts, err := decodeErasureBasisNativeKey(p.ctx, "object_guards", key)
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
	owners := make([]string, 0, len(ids))
	for id := range ids {
		owners = append(owners, id)
	}
	slices.Sort(owners)
	if len(owners) == 0 {
		return p.observer.Err()
	}
	d := &guardProjectionSession{ctx: p.ctx, exec: p.exec, maxRows: int64(p.observer.maxRows), maxBytes: int64(p.observer.maxBytes), admit: admit}
	if err := d.live(); err != nil {
		return err
	}
	for _, id := range owners {
		var dirty int64
		if err := p.exec.QueryRowContext(p.ctx, `SELECT count(*) FROM erasure_basis_guard_pending WHERE owner_atom_id=?`, id).Scan(&dirty); err != nil {
			return err
		}
		if dirty != 0 {
			return errErasureBasisSourceProjection
		}
		native, err := d.native(id)
		if err != nil {
			return err
		}
		if err = d.check(id, native); err != nil {
			return err
		}
		if err = p.observer.Err(); err != nil {
			return err
		}
		if len(p.observer.rows) != observed {
			return errErasureBasisPublication
		}
	}
	if err := p.observer.Err(); err != nil {
		return err
	}
	if len(p.observer.rows) != observed {
		return errErasureBasisPublication
	}
	return p.ctx.Err()
}
