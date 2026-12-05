package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// Inventory is independent of proof joins. Generation names one frozen physical
// namespace; After is its raw rowid. A page consumes at most 64 physical rows.
func soloIntegrityScanPendingKnowledge(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) error {
	if cursor.Phase != "knowledge_inventory" || cursor.PendingState != (SoloIntegrityPendingStateCursor{}) || cursor.Generation < 0 || cursor.Generation >= int64(len(soloIntegrityKnowledgeEmptyTables)) || cursor.After < 0 {
		return sanitationUnavailable()
	}
	table := soloIntegrityKnowledgeEmptyTables[cursor.Generation]
	var bad bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid<=0)`).Scan(&bad); err != nil {
		return err
	}
	limit := 64
	if bad {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "knowledge_inventory_nonpositive_row"})
		limit--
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
	last := cursor.After
	for _, id := range ids {
		if id <= last {
			return sanitationUnavailable()
		}
		last = id
		result.CheckedRows++
		valid, e := soloIntegrityKnowledgeRowBounds(ctx, conn, table, id)
		if e != nil {
			return e
		}
		if valid {
			valid, e = soloIntegrityPendingKnowledgeRow(ctx, conn, table, id, result)
			if e != nil {
				return e
			}
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "knowledge_inventory_" + table, Row: id})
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
		result.Next = &SoloIntegrityScanCursor{Phase: "knowledge_inventory", Generation: cursor.Generation, After: last}
	} else if cursor.Generation+1 < int64(len(soloIntegrityKnowledgeEmptyTables)) {
		result.Next = &SoloIntegrityScanCursor{Phase: "knowledge_inventory", Generation: cursor.Generation + 1}
	} else {
		result.Next = &SoloIntegrityScanCursor{Phase: "withdrawal_barriers"}
		if len(result.Findings) == 0 {
			result.Completed = append(result.Completed, "knowledge_physical_inventory")
		}
	}
	return nil
}

// Native scalar lengths are read before persisted payloads or child lists.
func soloIntegrityKnowledgeRowBounds(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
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
		if len(parts) > 64 {
			rows.Close()
			return false, nil
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	if len(parts) == 0 || len(parts) > 64 {
		return false, nil
	}
	var valid bool
	err = conn.QueryRowContext(ctx, `SELECT (`+strings.Join(parts, `+`)+`)<=131072 AND max(`+strings.Join(parts, `,`)+`)<=65536 FROM `+table+` WHERE rowid=?`, row).Scan(&valid)
	return valid, err
}

func soloIntegrityPendingKnowledgeRow(ctx context.Context, conn *sql.Conn, table string, row int64, result *SoloIntegrityWorkerResult) (bool, error) {
	if table == "knowledge_rebuild_plans" || table == "knowledge_rebuild_reference_sets" || table == "knowledge_rebuild_references" {
		return soloIntegrityPendingQueueRow(ctx, conn, table, row)
	}
	predicate := ""
	switch table {
	case "knowledge_records":
		predicate = `source_count BETWEEN 1 AND 16 AND source_count=(SELECT count(*) FROM knowledge_source_identities f WHERE f.knowledge_id=x.knowledge_id) AND EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=x.knowledge_id) AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id AND v.revision=1 AND v.principal=x.creator AND v.recorded_at=x.recorded_at)`
	case "knowledge_heads":
		var redacted bool
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_copy_redactions e JOIN knowledge_heads h ON h.knowledge_id=e.copy_id WHERE h.rowid=? AND e.copy_kind='knowledge')`, row).Scan(&redacted); err != nil {
			return false, err
		}
		if redacted {
			result.Pending = append(result.Pending, "knowledge_redacted_payload_accounting")
		}
		predicate = `revision=(SELECT max(revision) FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id) AND revision=(SELECT count(*) FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id) AND payload_bytes=(SELECT sum(length(CAST(body AS BLOB))) FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id) AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id AND v.revision=x.revision AND v.recorded_at=x.recorded_at) AND EXISTS(SELECT 1 FROM knowledge_invalidation_projection p WHERE p.knowledge_id=x.knowledge_id AND p.revision=x.revision) AND EXISTS(SELECT 1 FROM knowledge_lineage_barriers b WHERE b.knowledge_id=x.knowledge_id AND b.revision=x.revision AND b.recorded_at=x.recorded_at)`
		if redacted {
			predicate = strings.Replace(predicate, `payload_bytes=(SELECT sum(length(CAST(body AS BLOB))) FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id)`, `payload_bytes BETWEEN 1 AND 1048576`, 1)
		}
	case "knowledge_source_identities":
		predicate = `assertion_id=founding_evidence_id AND EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=x.knowledge_id AND s.revision=1 AND s.assertion_id=x.assertion_id AND s.evidence_id=x.founding_evidence_id)`
	case "knowledge_sources":
		predicate = `EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id AND v.revision=x.revision) AND EXISTS(SELECT 1 FROM knowledge_source_identities f WHERE f.knowledge_id=x.knowledge_id AND f.assertion_id=x.assertion_id AND f.founding_evidence_id=x.evidence_id) AND EXISTS(SELECT 1 FROM assertion_versions a WHERE a.assertion_id=x.assertion_id AND a.version=x.assertion_version) AND role IN ('substantive','reference_only','unknown')`
	case "knowledge_current_dependencies":
		predicate = `EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_sources s ON s.knowledge_id=h.knowledge_id AND s.revision=h.revision WHERE h.knowledge_id=x.knowledge_id AND h.revision=x.revision AND s.assertion_id=x.assertion_id AND s.assertion_version=x.assertion_version AND s.role=x.role AND s.evidence_id=x.evidence_id) AND EXISTS(SELECT 1 FROM knowledge_dependency_barriers b WHERE b.assertion_id=x.assertion_id)`
	case "knowledge_dependency_barriers":
		result.Pending = append(result.Pending, "knowledge_withdrawal_cursor_authority")
		predicate = `EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE a.assertion_id=x.assertion_id AND a.current_version=x.source_version AND v.created_at=x.recorded_at) AND dependents BETWEEN 1 AND 10000 AND dependents=(SELECT count(*) FROM (SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=x.assertion_id UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=x.assertion_id)) AND pending IN(0,1) AND (cursor='' OR length(cursor)=36)`
	case "knowledge_invalidation_projection":
		predicate = `stale IN(0,1) AND EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_records r ON r.knowledge_id=h.knowledge_id WHERE h.knowledge_id=x.knowledge_id AND h.revision=x.revision AND r.source_count=(SELECT count(*) FROM knowledge_current_dependencies d WHERE d.knowledge_id=x.knowledge_id)) AND NOT EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=x.knowledge_id AND revision=x.revision EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=x.knowledge_id) AND NOT EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=x.knowledge_id EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=x.knowledge_id AND revision=x.revision) AND (stale=0 OR EXISTS(SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id WHERE s.knowledge_id=x.knowledge_id AND s.revision=x.revision AND s.assertion_version<>a.current_version))`
	case "knowledge_lineage_barriers":
		predicate = `EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=x.knowledge_id AND h.revision=x.revision AND h.recorded_at=x.recorded_at)`
	case "knowledge_parent_edges", "knowledge_parent_bindings", "knowledge_versions":
		var id string
		var revision int
		if err := conn.QueryRowContext(ctx, `SELECT knowledge_id,revision FROM `+table+` WHERE rowid=?`, row).Scan(&id, &revision); err != nil {
			return false, err
		}
		var exists bool
		if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=? AND revision=?)`, id, revision).Scan(&exists); err != nil || !exists {
			return false, err
		}
		_, valid, err := soloIntegrityKnowledgeLineage(ctx, conn, id, revision)
		return valid, err
	case "knowledge_commands":
		predicate = `EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id AND v.revision=x.revision AND v.principal=x.principal AND v.command_id=x.command_id AND v.operation=x.operation AND v.recorded_at=x.recorded_at)`
	case "knowledge_lineage_frontier":
		result.Pending = append(result.Pending, "knowledge_lineage_frontier_authority")
		predicate = `origin_revision BETWEEN 1 AND 1024 AND done IN(0,1) AND (cursor='' OR length(cursor)=36) AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.origin_id AND v.revision=x.origin_revision) AND EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=x.node_id) AND EXISTS(SELECT 1 FROM knowledge_lineage_frontier f WHERE f.origin_id=x.origin_id AND f.origin_revision=x.origin_revision AND f.node_id=x.origin_id)`
	case "knowledge_invalidation_commands", "knowledge_lineage_sweep_commands":
		valid, err := soloIntegrityKnowledgeParticipants(ctx, conn, table, row)
		if valid {
			result.Pending = append(result.Pending, "knowledge_historical_sweep_authority")
		}
		return valid, err
	case "knowledge_invalidation_participants", "knowledge_lineage_sweep_participants":
		parent := strings.TrimSuffix(table, "participants") + "commands"
		predicate = `stale IN(0,1) AND EXISTS(SELECT 1 FROM ` + parent + ` c WHERE c.principal=x.principal AND c.command_id=x.command_id) AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.knowledge_id AND v.revision=x.revision)`
		if table == "knowledge_invalidation_participants" {
			predicate += ` AND EXISTS(SELECT 1 FROM knowledge_invalidation_commands c JOIN knowledge_sources s ON s.knowledge_id=x.knowledge_id AND s.revision=x.revision AND s.assertion_id=c.assertion_id WHERE c.principal=x.principal AND c.command_id=x.command_id AND x.knowledge_id>c.first_cursor AND x.knowledge_id<=c.last_cursor)`
		}
	case "knowledge_selections":
		result.Pending = append(result.Pending, "knowledge_retained_selection_authority")
		predicate = `EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_records r ON r.knowledge_id=v.knowledge_id WHERE v.knowledge_id=x.knowledge_id AND v.revision=x.revision AND v.status=x.knowledge_status AND v.body_hash=x.body_hash AND v.sources_hash=x.sources_hash AND r.memberships=x.memberships AND r.memberships_hash=x.memberships_hash AND v.recorded_at<=x.recorded_at)`
	default:
		return false, nil
	}
	var valid sql.NullBool
	err := conn.QueryRowContext(ctx, `SELECT (`+predicate+`) FROM `+table+` x WHERE rowid=?`, row).Scan(&valid)
	return valid.Valid && valid.Bool, err
}

func soloIntegrityKnowledgeParticipants(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
	var association bool
	predicate := `EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=x.origin_id AND v.revision=x.origin_revision)`
	if table == "knowledge_invalidation_commands" {
		predicate = `EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=x.assertion_id AND v.version=x.source_version) AND finished IN(0,1) AND (first_cursor='' OR length(first_cursor)=36) AND (last_cursor='' OR length(last_cursor)=36) AND last_cursor>=first_cursor AND (participant_count=0 AND first_cursor=last_cursor AND finished=1 OR participant_count>0 AND last_cursor>first_cursor)`
	}
	if err := conn.QueryRowContext(ctx, `SELECT (`+predicate+`) FROM `+table+` x WHERE rowid=?`, row).Scan(&association); err != nil || !association {
		return false, err
	}
	var principal, command, digest string
	var count int
	if err := conn.QueryRowContext(ctx, `SELECT principal,command_id,participant_count,participants_hash FROM `+table+` WHERE rowid=?`, row).Scan(&principal, &command, &count, &digest); err != nil {
		return false, err
	}
	if count < 0 || count > 16 {
		return false, nil
	}
	child := strings.TrimSuffix(table, "commands") + "participants"
	rows, err := conn.QueryContext(ctx, `SELECT knowledge_id,revision,stale FROM `+child+` WHERE principal=? AND command_id=? ORDER BY knowledge_id LIMIT 17`, principal, command)
	if err != nil {
		return false, err
	}
	participants := make([]domain.KnowledgeInvalidationParticipant, 0, 16)
	for rows.Next() {
		var p domain.KnowledgeInvalidationParticipant
		if err = rows.Scan(&p.KnowledgeID, &p.Revision, &p.Stale); err != nil {
			rows.Close()
			return false, err
		}
		participants = append(participants, p)
	}
	err = rows.Err()
	rows.Close()
	return err == nil && len(participants) == count && invalidationBatchHash(participants) == digest, err
}
