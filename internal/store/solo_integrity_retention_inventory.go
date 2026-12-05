package store

import (
	"context"
	"database/sql"
)

// This is physical coverage, not a complete retention/erasure authority proof.
// Generation selects a frozen native table; After is its raw rowid. A page
// visits one row, without joins that could hide an orphan. The source helper
// has at most 61 logical dependency rows on the native unique-key schema:
// object proof 27, overlapping first-seal proof 32, physical scalar checks 2.
// Including this inventory row and two EXISTS probes reserves 64 rows. This
// bound is on returned dependency operands, not SQLite VM work or SQL count.
// The terminal table is unsupported by the source helper. Its terminal page
// additionally probes all frozen namespaces for whole-store emptiness, at most
// 29 scalar operands plus the ordinary two probes and one physical row.
func soloIntegrityScanRetentionErasureInventory(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) error {
	if cursor.Phase != "retention_erasure_inventory" || cursor.PendingState != (SoloIntegrityPendingStateCursor{}) || cursor.Generation < 0 || cursor.Generation >= int64(len(soloIntegrityRetentionErasureTables)) || cursor.After < 0 {
		return sanitationUnavailable()
	}
	table := soloIntegrityRetentionErasureTables[cursor.Generation]
	// erasure_fts_scrubs and erasure_vector_scrubs are WITHOUT ROWID tables:
	// there is no raw rowid to page or to be nonpositive. Their families are
	// unsupported by the source helper, so one occupancy probe decides the
	// whole namespace. The name resolves as SQL does, temp before main.
	var withoutRowid bool
	if err := conn.QueryRowContext(ctx, `SELECT wr FROM pragma_table_list WHERE name=? AND schema IN ('temp','main') ORDER BY schema='temp' DESC LIMIT 1`, table).Scan(&withoutRowid); err != nil {
		return err
	}
	if withoutRowid {
		if cursor.After != 0 {
			return sanitationUnavailable()
		}
		var occupied bool
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+`)`).Scan(&occupied); err != nil {
			return err
		}
		result.CheckedRows = 2
		if occupied {
			result.CheckedRows = 3
			result.Pending = append(result.Pending, "retention_family_"+table)
		}
		return soloIntegrityRetentionInventoryNext(ctx, conn, cursor, result)
	}
	var bad bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid<=0)`).Scan(&bad); err != nil {
		return err
	}
	if bad {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "retention_inventory_nonpositive_row"})
	}
	// Read a boolean, never an unbounded persisted kind, for typed routing.
	kind := "0"
	if table == "erasure_objects" || table == "erasure_payload_redactions" {
		kind = `object_kind IN ('source','evidence','assertion')`
	}
	var row int64
	var supported bool
	err := conn.QueryRowContext(ctx, `SELECT rowid,`+kind+` FROM `+table+` WHERE rowid>? ORDER BY rowid LIMIT 1`, cursor.After).Scan(&row, &supported)
	last := cursor.After
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil {
		if row <= last {
			return sanitationUnavailable()
		}
		last = row
		if supported {
			result.CheckedRows = 64 // Conservative dependency reservation, not 64 objects.
			proof, e := soloIntegrityRetentionErasureSourceRow(ctx, conn, table, row)
			if e != nil {
				return e
			}
			if !proof.Valid {
				result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "retention_inventory_source_binding", Row: row})
			} else if proof.NeedsGC {
				result.Pending = append(result.Pending, "retention_erasure_source_gc")
			}
		} else {
			result.CheckedRows = 3 // Row and the two bounded existence probes.
			result.Pending = append(result.Pending, "retention_family_"+table)
		}
	} else {
		result.CheckedRows = 2 // Existence probes; no physical row was returned.
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		if last == cursor.After {
			return sanitationUnavailable()
		}
		result.Next = &SoloIntegrityScanCursor{Phase: cursor.Phase, Generation: cursor.Generation, After: last}
		return nil
	}
	return soloIntegrityRetentionInventoryNext(ctx, conn, cursor, result)
}

// soloIntegrityRetentionInventoryNext ends a namespace: the next generation,
// or after the terminal one the whole-store emptiness probes.
func soloIntegrityRetentionInventoryNext(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) (err error) {
	if cursor.Generation+1 < int64(len(soloIntegrityRetentionErasureTables)) {
		result.Next = &SoloIntegrityScanCursor{Phase: cursor.Phase, Generation: cursor.Generation + 1}
	} else {
		result.Next = &SoloIntegrityScanCursor{Phase: "pending_work"}
		if len(result.Findings) == 0 {
			// The cursor proves progress, not absence in earlier namespaces.
			// Probe their complete physical contents again at this same artifact
			// cut; neither After nor joins may hide a row from an empty proof.
			empty := true
			for _, namespace := range soloIntegrityRetentionErasureTables {
				var occupied bool
				if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+namespace+`)`).Scan(&occupied); err != nil {
					return err
				}
				result.CheckedRows++
				if occupied {
					empty = false
					break
				}
			}
			if empty {
				result.Completed = append(result.Completed, "retention_erasure_receipts_empty")
			}
			result.Completed = append(result.Completed, "retention_erasure_physical_inventory")
		}
	}
	return nil
}
