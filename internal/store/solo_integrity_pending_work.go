package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Each physical namespace is traversed independently. Parent joins are proof
// inputs, never an inventory filter: otherwise an orphan can disappear at EOF.
func soloIntegrityScanPendingWork(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) error {
	if !soloIntegrityPendingStateCursorValid(cursor) || cursor.Generation < 0 || cursor.Generation >= int64(len(soloIntegrityPendingWorkTables)) || cursor.After < 0 {
		return sanitationUnavailable()
	}
	table := soloIntegrityPendingWorkTables[cursor.Generation]
	var badRow bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid<=0)`).Scan(&badRow); err != nil {
		return err
	}
	if badRow {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "pending_work_nonpositive_row"})
	}
	limit := 64
	if badRow {
		limit = 63
	}
	// Leave room for the additional State event inventory when replay starts.
	if table == "solo_compensation_receipts" {
		limit = 32
	}
	rows, err := conn.QueryContext(ctx, `SELECT rowid FROM `+table+` WHERE rowid>? ORDER BY rowid LIMIT ?`, cursor.After, limit)
	if err != nil {
		return err
	}
	ids := make([]int64, 0, 64)
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if cursor.PendingState.Version != 0 && len(ids) == 0 {
		return sanitationUnavailable()
	}
	last := cursor.After
	for _, id := range ids {
		if id <= last {
			return sanitationUnavailable()
		}
		if cursor.PendingState.Version != 0 && id != cursor.PendingState.ReceiptRow {
			return sanitationUnavailable()
		}
		result.CheckedRows++
		valid, e := soloIntegrityPendingRowBounds(ctx, conn, table, id)
		if e != nil {
			return e
		}
		if valid && table == "solo_compensation_receipts" {
			progress := cursor.PendingState
			state, accepted, stepErr := soloPendingStateReceiptStep(ctx, conn, id, &progress)
			if stepErr == sql.ErrNoRows {
				accepted, stepErr = false, nil
			}
			if stepErr != nil {
				return stepErr
			}
			if state {
				// One raw receipt plus one replayed State effect. Dependency
				// lookups are bounded by the existing producer payload limits;
				// CheckedRows does not claim a 64-total-dependency-row budget.
				result.CheckedRows++
				if !accepted {
					result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "pending_work_" + table, Row: id})
					result.Next = &SoloIntegrityScanCursor{Phase: "pending_work", After: id, Generation: cursor.Generation}
				} else if progress.Stage == 2 {
					result.Next = &SoloIntegrityScanCursor{Phase: "pending_work", After: id, Generation: cursor.Generation}
				} else {
					result.Next = &SoloIntegrityScanCursor{Phase: "pending_work", After: last, Generation: cursor.Generation, PendingState: progress}
				}
				return ctx.Err()
			}
			if cursor.PendingState.Version != 0 {
				return sanitationUnavailable()
			}
		}
		if valid {
			switch table {
			case "intake_outbox", "embedding_reindex_items", "maintenance_jobs", "knowledge_rebuild_plans", "knowledge_rebuild_reference_sets", "knowledge_rebuild_references":
				valid, e = soloIntegrityPendingQueueRow(ctx, conn, table, id)
			case "solo_previews", "solo_preview_effects", "solo_preview_seals", "solo_compensation_receipts", "solo_support_barriers", "solo_integrity_jobs", "solo_integrity_steps", "solo_restore_dispositions", "solo_historical_authority":
				valid, e = soloIntegrityPendingControlRow(ctx, conn, table, id)
			default:
				valid, e = soloIntegrityPendingRegistryRow(ctx, conn, table, id)
			}
		}
		if e != nil {
			return e
		}
		last = id
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "pending_work_" + table, Row: id})
		}
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		if last == cursor.After {
			return sanitationUnavailable()
		}
		result.Next = &SoloIntegrityScanCursor{Phase: "pending_work", After: last, Generation: cursor.Generation}
	} else if cursor.Generation+1 < int64(len(soloIntegrityPendingWorkTables)) {
		result.Next = &SoloIntegrityScanCursor{Phase: "pending_work", Generation: cursor.Generation + 1}
	} else if len(result.Findings) == 0 {
		result.Completed = append(result.Completed, "pending_work")
	}
	return nil
}

// Bound scalar storage before copying any persisted row. The schema is already
// pinned by the immutable worker; only its fixed namespace/column names enter SQL.
// Parent validators separately bound their child sets before materializing them.
func soloIntegrityPendingRowBounds(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
	found := false
	for _, name := range soloIntegrityPendingWorkTables {
		found = found || name == table
	}
	if !found || row <= 0 {
		return false, nil
	}
	rows, err := conn.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	parts := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return false, err
		}
		parts = append(parts, `coalesce(length(CAST("`+strings.ReplaceAll(name, `"`, `""`)+`" AS BLOB)),0)`)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	if len(parts) == 0 || len(parts) > 64 {
		return false, fmt.Errorf("pending work schema unavailable")
	}
	var valid bool
	err = conn.QueryRowContext(ctx, `SELECT (`+strings.Join(parts, `+`)+`)<=131072 AND max(`+strings.Join(parts, `,`)+`)<=65536 FROM `+table+` WHERE rowid=?`, row).Scan(&valid)
	return valid, err
}

func soloIntegrityPendingExists(ctx context.Context, conn *sql.Conn, query string, args ...any) (bool, error) {
	var valid bool
	err := conn.QueryRowContext(ctx, `SELECT EXISTS(`+query+`)`, args...).Scan(&valid)
	return valid, err
}
