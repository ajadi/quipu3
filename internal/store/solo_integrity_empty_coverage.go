package store

import (
	"context"
	"database/sql"
	"slices"
)

// Until a typed recovery-graph proof is available, every durable Solo control
// namespace is conservative pending work. This includes orphaned identities,
// effects and payload bindings, not merely commands visible through joins.
var soloIntegrityPendingWorkTables = []string{
	"intake_outbox", "embedding_reindex_items", "maintenance_jobs",
	"knowledge_rebuild_plans", "knowledge_rebuild_reference_sets", "knowledge_rebuild_references",
	"solo_sessions", "solo_session_admissions", "solo_session_consumers",
	"solo_session_admission_seals", "solo_session_consumer_receipts", "solo_session_phases",
	"solo_targets", "solo_payloads", "solo_payload_sources", "solo_payload_seals",
	"solo_payload_redactions", "solo_commands", "solo_command_initial_steps",
	"solo_session_effects", "solo_effect_sources", "solo_effect_seals",
	"solo_previews", "solo_preview_effects", "solo_preview_seals", "solo_command_steps",
	"solo_compensation_receipts", "solo_support_barriers", "solo_integrity_jobs", "solo_integrity_steps",
	"solo_restore_dispositions", "solo_historical_authority",
}

// These are physical namespaces, rather than receipt joins or copy views: an
// orphaned child or an unpublished redaction still prevents an empty proof.
var soloIntegrityRetentionErasureTables = []string{
	"source_lifecycle_receipts", "source_retention_receipts",
	"state_retention_checkpoints", "state_retention_views",
	"erasure_atom_redactions", "erasure_atom_roots", "erasure_authorities",
	"erasure_copy_redactions", "erasure_edges", "erasure_fts_scrubs", "erasure_gc",
	"erasure_history_redactions", "erasure_objects", "erasure_operational_redactions",
	"erasure_payload_redactions", "erasure_procedure_redactions", "erasure_procedure_roots",
	"erasure_receipts", "erasure_restore_audits", "erasure_restore_closures",
	"erasure_restore_history", "erasure_restore_roots", "erasure_retained_redactions",
	"erasure_source_roots", "erasure_usage_outcome_redactions", "erasure_vector_scrubs",
	"erasure_working_context_redactions", "erasure_working_context_roots",
	"solo_payload_redactions",
}

// The caller supplies only the frozen lists above, on the authenticated artifact
// connection. EXISTS reads no payload and stops at the first physical row,
// including nonpositive rowids. Missing tables and cancellation fail closed.
func soloIntegrityPhysicalTablesEmpty(ctx context.Context, conn *sql.Conn, tables []string) (bool, error) {
	for _, table := range tables {
		var occupied bool
		if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+")").Scan(&occupied); err != nil {
			return false, err
		}
		if occupied {
			return false, nil
		}
	}
	return true, nil
}

func soloIntegrityRetentionErasureEmpty(ctx context.Context, conn *sql.Conn, result *SoloIntegrityWorkerResult) error {
	if len(result.Findings) != 0 {
		return nil
	}
	empty, err := soloIntegrityPhysicalTablesEmpty(ctx, conn, soloIntegrityRetentionErasureTables)
	if err != nil {
		return err
	}
	if empty {
		result.Completed = append(result.Completed, "retention_erasure_receipts_empty")
		slices.Sort(result.Completed)
		result.Completed = slices.Compact(result.Completed)
	}
	return nil
}

func soloIntegrityPendingWorkEmpty(ctx context.Context, conn *sql.Conn, result *SoloIntegrityWorkerResult) error {
	if len(result.Findings) != 0 {
		return nil
	}
	empty, err := soloIntegrityPhysicalTablesEmpty(ctx, conn, soloIntegrityPendingWorkTables)
	if err != nil {
		return err
	}
	if empty {
		result.Completed = append(result.Completed, "pending_work_empty")
		slices.Sort(result.Completed)
		result.Completed = slices.Compact(result.Completed)
	}
	return nil
}
