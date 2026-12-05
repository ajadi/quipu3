package store

import (
	"context"
	"database/sql"
	"errors"
)

var errErasureBasisCaptureUnsupported = errors.New("unsupported native erasure basis capture family")

type erasureBasisCaptureFunc func(context.Context, erasureBasisReader, string, string) (erasureBasisSourceFact, error)

// captureErasureBasisNativeUsing routes only the frozen schema64 native vocabulary.
// It neither enrolls writers nor activates bootstrap/issuance. Derived physical
// indexes and schema065 ledger rows are deliberately not native capture facts.
func captureErasureBasisNativeUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	if err := ctx.Err(); err != nil {
		return erasureBasisSourceFact{}, err
	}
	adapter, ok := erasureBasisCaptureAdapter(family)
	if !ok {
		return erasureBasisSourceFact{}, errErasureBasisCaptureUnsupported
	}
	if _, err := decodeErasureBasisNativeKey(ctx, family, nativeKey); err != nil {
		return erasureBasisSourceFact{}, err
	}
	if tx == nil {
		return erasureBasisSourceFact{}, errErasureBasisSource
	}
	fact, err := adapter(ctx, tx, family, nativeKey)
	if err != nil {
		return erasureBasisSourceFact{}, err
	}
	if err := ctx.Err(); err != nil {
		return erasureBasisSourceFact{}, err
	}
	if fact.Family != family || fact.NativeKey != nativeKey || fact.NativeRevision < 0 || len(fact.Metadata) == 0 || fact.MetadataHash != knowledgeHash(fact.Metadata) {
		return erasureBasisSourceFact{}, errErasureBasisSource
	}
	return fact, nil
}

// The closed switch is independent of the compiled SQL registry. The inventory
// test detects additions or omissions; unknown names never get a generic reader.
func erasureBasisCaptureAdapter(family string) (erasureBasisCaptureFunc, bool) {
	switch family {
	case "atom_memberships", "atom_tags", "atom_value_profiles", "atoms", "events", "membership_events", "object_guards":
		return captureErasureBasisAtomUsing, true
	case "authorization_config", "authorization_events", "client_grant_events", "client_grants", "legacy_scope_bindings", "policy_state", "project_registry", "scope_registry", "scopes":
		return captureErasureBasisAuthorityUsing, true
	case "erasure_procedure_redactions", "erasure_working_context_redactions", "erasure_working_context_roots", "procedure_commands", "procedure_dependencies", "procedure_records", "procedure_versions", "working_context_commands", "working_context_dependencies", "working_context_records", "working_context_versions":
		return captureErasureBasisContextProcedureUsing, true
	case "cutover_commits", "cutover_decisions", "cutover_inputs", "cutover_origins", "cutover_receipt_reference_sets", "cutover_receipt_references", "cutover_receipts", "cutover_runs":
		return captureErasureBasisCutoverUsing, true
	case "contradiction_commands", "contradiction_participant_events", "supersession_commands", "supersession_history_captures", "supersession_history_record_sets", "supersession_history_records", "supersession_history_references", "supersession_participant_events":
		return captureErasureBasisHistoryUsing, true
	case "core_metadata", "schema_migrations":
		return captureErasureBasisIdentityUsing, true
	case "knowledge_current_dependencies", "knowledge_dependency_barriers", "knowledge_invalidation_commands", "knowledge_invalidation_participants", "knowledge_invalidation_projection", "knowledge_lineage_barriers", "knowledge_lineage_frontier", "knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants", "knowledge_rebuild_plans", "knowledge_rebuild_reference_sets", "knowledge_rebuild_references":
		return captureErasureBasisKnowledgeOperationalUsing, true
	case "erasure_atom_roots", "erasure_authorities", "erasure_edges", "erasure_fts_scrubs", "erasure_gc", "erasure_history_redactions", "erasure_objects", "erasure_operational_redactions", "erasure_receipts", "erasure_restore_audits", "erasure_restore_closures", "erasure_restore_history", "erasure_restore_roots", "erasure_retained_redactions", "erasure_source_roots", "erasure_vector_scrubs":
		return captureErasureBasisLedgerUsing, true
	case "memory_effect_outputs", "memory_effect_references", "memory_ingest_bindings", "memory_policy_candidates", "memory_policy_effects":
		return captureErasureBasisMemoryUsing, true
	case "erasure_payload_redactions":
		return captureErasureBasisPayloadUsing, true
	case "erasure_atom_redactions", "erasure_copy_redactions":
		return captureErasureBasisRedactionUsing, true
	case "client_attribution", "consolidation_group_heads", "consolidation_plans", "consolidation_reference_sets", "consolidation_references", "consolidation_selections", "embedding_generations", "embedding_reindex_items", "erasure_procedure_roots", "intake_outbox", "maintenance_jobs", "procedure_environment_commands", "procedure_environment_heads", "source_lifecycle_receipts", "source_retention_receipts":
		return captureErasureBasisRemainingUsing, true
	case "knowledge_selections", "selection_event_roots", "selection_events":
		return captureErasureBasisSelectionUsing, true
	case "solo_command_initial_steps", "solo_command_steps", "solo_commands", "solo_compensation_receipts", "solo_effect_seals", "solo_effect_sources", "solo_historical_authority", "solo_integrity_jobs", "solo_integrity_steps", "solo_preview_effects", "solo_preview_seals", "solo_previews", "solo_restore_dispositions", "solo_session_admission_seals", "solo_session_admissions", "solo_session_consumer_receipts", "solo_session_consumers", "solo_session_effects", "solo_session_phases", "solo_sessions", "solo_support_barriers":
		return captureErasureBasisSoloUsing, true
	case "assertion_versions", "assertions", "evidence_assessment_basis", "evidence_assessments", "evidence_records", "intake_events":
		return captureErasureBasisSourceUsing, true
	case "state_authority", "state_checkpoint", "state_effects", "state_intake_identities", "state_projection", "state_retention_checkpoints", "state_retention_views":
		return captureErasureBasisStateUsing, true
	case "episode_commands", "episode_entries", "episode_entry_sources", "episode_heads", "episode_sources", "episodes", "knowledge_commands", "knowledge_heads", "knowledge_parent_bindings", "knowledge_parent_edges", "knowledge_records", "knowledge_source_identities", "knowledge_sources", "knowledge_versions", "representation_derivations", "representations":
		return captureErasureBasisStructuredUsing, true
	case "supersession_temporal_compositions", "supersession_temporal_notifications", "supersession_temporal_roles", "temporal_assertions", "temporal_frames", "temporal_reviews", "temporal_segments":
		return captureErasureBasisTemporalUsing, true
	case "erasure_usage_outcome_redactions", "solo_payload_redactions", "solo_payload_seals", "solo_payload_sources", "solo_payloads", "solo_targets", "usage_outcome_dependencies", "usage_outcomes":
		return captureErasureBasisUsageSoloUsing, true
	default:
		return nil, false
	}
}

// erasureBasisCaptureFamilies returns a fresh, sorted declared routing inventory.
// All adapters must be published together before this draft can be compiled.
func erasureBasisCaptureFamilies() []string {
	return []string{
		"assertion_versions",
		"assertions",
		"atom_memberships",
		"atom_tags",
		"atom_value_profiles",
		"atoms",
		"authorization_config",
		"authorization_events",
		"client_attribution",
		"client_grant_events",
		"client_grants",
		"consolidation_group_heads",
		"consolidation_plans",
		"consolidation_reference_sets",
		"consolidation_references",
		"consolidation_selections",
		"contradiction_commands",
		"contradiction_participant_events",
		"core_metadata",
		"cutover_commits",
		"cutover_decisions",
		"cutover_inputs",
		"cutover_origins",
		"cutover_receipt_reference_sets",
		"cutover_receipt_references",
		"cutover_receipts",
		"cutover_runs",
		"embedding_generations",
		"embedding_reindex_items",
		"episode_commands",
		"episode_entries",
		"episode_entry_sources",
		"episode_heads",
		"episode_sources",
		"episodes",
		"erasure_atom_redactions",
		"erasure_atom_roots",
		"erasure_authorities",
		"erasure_copy_redactions",
		"erasure_edges",
		"erasure_fts_scrubs",
		"erasure_gc",
		"erasure_history_redactions",
		"erasure_objects",
		"erasure_operational_redactions",
		"erasure_payload_redactions",
		"erasure_procedure_redactions",
		"erasure_procedure_roots",
		"erasure_receipts",
		"erasure_restore_audits",
		"erasure_restore_closures",
		"erasure_restore_history",
		"erasure_restore_roots",
		"erasure_retained_redactions",
		"erasure_source_roots",
		"erasure_usage_outcome_redactions",
		"erasure_vector_scrubs",
		"erasure_working_context_redactions",
		"erasure_working_context_roots",
		"events",
		"evidence_assessment_basis",
		"evidence_assessments",
		"evidence_records",
		"intake_events",
		"intake_outbox",
		"knowledge_commands",
		"knowledge_current_dependencies",
		"knowledge_dependency_barriers",
		"knowledge_heads",
		"knowledge_invalidation_commands",
		"knowledge_invalidation_participants",
		"knowledge_invalidation_projection",
		"knowledge_lineage_barriers",
		"knowledge_lineage_frontier",
		"knowledge_lineage_sweep_commands",
		"knowledge_lineage_sweep_participants",
		"knowledge_parent_bindings",
		"knowledge_parent_edges",
		"knowledge_rebuild_plans",
		"knowledge_rebuild_reference_sets",
		"knowledge_rebuild_references",
		"knowledge_records",
		"knowledge_selections",
		"knowledge_source_identities",
		"knowledge_sources",
		"knowledge_versions",
		"legacy_scope_bindings",
		"maintenance_jobs",
		"membership_events",
		"memory_effect_outputs",
		"memory_effect_references",
		"memory_ingest_bindings",
		"memory_policy_candidates",
		"memory_policy_effects",
		"object_guards",
		"policy_state",
		"procedure_commands",
		"procedure_dependencies",
		"procedure_environment_commands",
		"procedure_environment_heads",
		"procedure_records",
		"procedure_versions",
		"project_registry",
		"representation_derivations",
		"representations",
		"schema_migrations",
		"scope_registry",
		"scopes",
		"selection_event_roots",
		"selection_events",
		"solo_command_initial_steps",
		"solo_command_steps",
		"solo_commands",
		"solo_compensation_receipts",
		"solo_effect_seals",
		"solo_effect_sources",
		"solo_historical_authority",
		"solo_integrity_jobs",
		"solo_integrity_steps",
		"solo_payload_redactions",
		"solo_payload_seals",
		"solo_payload_sources",
		"solo_payloads",
		"solo_preview_effects",
		"solo_preview_seals",
		"solo_previews",
		"solo_restore_dispositions",
		"solo_session_admission_seals",
		"solo_session_admissions",
		"solo_session_consumer_receipts",
		"solo_session_consumers",
		"solo_session_effects",
		"solo_session_phases",
		"solo_sessions",
		"solo_support_barriers",
		"solo_targets",
		"source_lifecycle_receipts",
		"source_retention_receipts",
		"state_authority",
		"state_checkpoint",
		"state_effects",
		"state_intake_identities",
		"state_projection",
		"state_retention_checkpoints",
		"state_retention_views",
		"supersession_commands",
		"supersession_history_captures",
		"supersession_history_record_sets",
		"supersession_history_records",
		"supersession_history_references",
		"supersession_participant_events",
		"supersession_temporal_compositions",
		"supersession_temporal_notifications",
		"supersession_temporal_roles",
		"temporal_assertions",
		"temporal_frames",
		"temporal_reviews",
		"temporal_segments",
		"usage_outcome_dependencies",
		"usage_outcomes",
		"working_context_commands",
		"working_context_dependencies",
		"working_context_records",
		"working_context_versions",
	}
}

func captureErasureBasisNative(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisNativeUsing(ctx, reader, family, nativeKey)
}
