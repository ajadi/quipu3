-- Private forward authority storage. Installation does not activate enrollment.
-- Genesis may be sealed only by the future complete, admitted bootstrap producer.
-- SQL proves structural seals, never canonical SHA, enrollment or journal authority.
-- Native keys are exact canonical JSON PK tuples, not digests; typed decoders
-- enforce column order/types and revision semantics (0 means no native revision).
CREATE TABLE erasure_basis_commits (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
 schema_version INTEGER NOT NULL CHECK(schema_version>0),
 rule_version INTEGER NOT NULL CHECK(rule_version=1),
 source_epoch INTEGER NOT NULL CHECK(source_epoch>0),
 mode TEXT NOT NULL CHECK(mode IN ('bootstrap','transition')),
 previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64 AND previous_hash NOT GLOB '*[^0-9a-f]*'),
 fact_count INTEGER NOT NULL CHECK(fact_count>=0),
 relation_count INTEGER NOT NULL CHECK(relation_count>=0),
 commit_hash TEXT NOT NULL CHECK(length(commit_hash)=64 AND commit_hash NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE TABLE erasure_basis_facts (
 sequence INTEGER NOT NULL REFERENCES erasure_basis_commits(sequence) DEFERRABLE INITIALLY DEFERRED,
 ordinal INTEGER NOT NULL CHECK(ordinal>0),
 family TEXT NOT NULL CHECK(family IN (
    'assertion_versions',
    'assertions',
    'atom_memberships',
    'atom_tags',
    'atom_value_profiles',
    'atoms',
    'authorization_config',
    'authorization_events',
    'client_attribution',
    'client_grant_events',
    'client_grants',
    'consolidation_group_heads',
    'consolidation_plans',
    'consolidation_reference_sets',
    'consolidation_references',
    'consolidation_selections',
    'contradiction_commands',
    'contradiction_participant_events',
    'core_metadata',
    'cutover_commits',
    'cutover_decisions',
    'cutover_inputs',
    'cutover_origins',
    'cutover_receipt_reference_sets',
    'cutover_receipt_references',
    'cutover_receipts',
    'cutover_runs',
    'embedding_generations',
    'embedding_reindex_items',
    'episode_commands',
    'episode_entries',
    'episode_entry_sources',
    'episode_heads',
    'episode_sources',
    'episodes',
    'erasure_atom_redactions',
    'erasure_atom_roots',
    'erasure_authorities',
    'erasure_copy_redactions',
    'erasure_edges',
    'erasure_fts_scrubs',
    'erasure_gc',
    'erasure_history_redactions',
    'erasure_objects',
    'erasure_operational_redactions',
    'erasure_payload_redactions',
    'erasure_procedure_redactions',
    'erasure_procedure_roots',
    'erasure_receipts',
    'erasure_restore_audits',
    'erasure_restore_closures',
    'erasure_restore_history',
    'erasure_restore_roots',
    'erasure_retained_redactions',
    'erasure_source_roots',
    'erasure_usage_outcome_redactions',
    'erasure_vector_scrubs',
    'erasure_working_context_redactions',
    'erasure_working_context_roots',
    'events',
    'evidence_assessment_basis',
    'evidence_assessments',
    'evidence_records',
    'intake_events',
    'intake_outbox',
    'knowledge_commands',
    'knowledge_current_dependencies',
    'knowledge_dependency_barriers',
    'knowledge_heads',
    'knowledge_invalidation_commands',
    'knowledge_invalidation_participants',
    'knowledge_invalidation_projection',
    'knowledge_lineage_barriers',
    'knowledge_lineage_frontier',
    'knowledge_lineage_sweep_commands',
    'knowledge_lineage_sweep_participants',
    'knowledge_parent_bindings',
    'knowledge_parent_edges',
    'knowledge_rebuild_plans',
    'knowledge_rebuild_reference_sets',
    'knowledge_rebuild_references',
    'knowledge_records',
    'knowledge_selections',
    'knowledge_source_identities',
    'knowledge_sources',
    'knowledge_versions',
    'legacy_scope_bindings',
    'maintenance_jobs',
    'membership_events',
    'memory_effect_outputs',
    'memory_effect_references',
    'memory_ingest_bindings',
    'memory_policy_candidates',
    'memory_policy_effects',
    'object_guards',
    'policy_state',
    'procedure_commands',
    'procedure_dependencies',
    'procedure_environment_commands',
    'procedure_environment_heads',
    'procedure_records',
    'procedure_versions',
    'project_registry',
    'representation_derivations',
    'representations',
    'schema_migrations',
    'scope_registry',
    'scopes',
    'selection_event_roots',
    'selection_events',
    'solo_command_initial_steps',
    'solo_command_steps',
    'solo_commands',
    'solo_compensation_receipts',
    'solo_effect_seals',
    'solo_effect_sources',
    'solo_historical_authority',
    'solo_integrity_jobs',
    'solo_integrity_steps',
    'solo_payload_redactions',
    'solo_payload_seals',
    'solo_payload_sources',
    'solo_payloads',
    'solo_preview_effects',
    'solo_preview_seals',
    'solo_previews',
    'solo_restore_dispositions',
    'solo_session_admission_seals',
    'solo_session_admissions',
    'solo_session_consumer_receipts',
    'solo_session_consumers',
    'solo_session_effects',
    'solo_session_phases',
    'solo_sessions',
    'solo_support_barriers',
    'solo_targets',
    'source_lifecycle_receipts',
    'source_retention_receipts',
    'state_authority',
    'state_checkpoint',
    'state_effects',
    'state_intake_identities',
    'state_projection',
    'state_retention_checkpoints',
    'state_retention_views',
    'supersession_commands',
    'supersession_history_captures',
    'supersession_history_record_sets',
    'supersession_history_records',
    'supersession_history_references',
    'supersession_participant_events',
    'supersession_temporal_compositions',
    'supersession_temporal_notifications',
    'supersession_temporal_roles',
    'temporal_assertions',
    'temporal_frames',
    'temporal_reviews',
    'temporal_segments',
    'usage_outcome_dependencies',
    'usage_outcomes',
    'working_context_commands',
    'working_context_dependencies',
    'working_context_records',
    'working_context_versions'
  )),
 native_key TEXT NOT NULL CHECK(length(CAST(native_key AS BLOB)) BETWEEN 1 AND 2048 AND json_valid(native_key) AND json_type(native_key)='array'),
 fact_version INTEGER NOT NULL CHECK(fact_version>0),
 prior_sequence INTEGER, prior_ordinal INTEGER,
 producer_kind TEXT NOT NULL CHECK(producer_kind IN ('bootstrap','insert','replace','tombstone','redact','import','restore')),
 producer_key TEXT NOT NULL CHECK(length(CAST(producer_key AS BLOB)) BETWEEN 1 AND 2048 AND json_valid(producer_key) AND json_type(producer_key)='array'),
 native_revision INTEGER NOT NULL CHECK(native_revision>=0),
 disposition TEXT NOT NULL CHECK(disposition IN ('live','tombstone')),
 byte_count INTEGER NOT NULL CHECK(byte_count>=0),
 chunk_count INTEGER NOT NULL CHECK(chunk_count>=0),
 metadata_hash TEXT NOT NULL CHECK(length(metadata_hash)=64 AND metadata_hash NOT GLOB '*[^0-9a-f]*'),
 CHECK((prior_sequence IS NULL)=(prior_ordinal IS NULL)),
 PRIMARY KEY(sequence,ordinal), UNIQUE(sequence,family,native_key),
 FOREIGN KEY(prior_sequence,prior_ordinal) REFERENCES erasure_basis_facts(sequence,ordinal) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX erasure_basis_asof ON erasure_basis_facts(family,native_key,sequence DESC);
CREATE TABLE erasure_basis_chunks (
 sequence INTEGER NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal>0),
 chunk INTEGER NOT NULL CHECK(chunk>0),
 bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 4096),
 PRIMARY KEY(sequence,ordinal,chunk),
 FOREIGN KEY(sequence,ordinal) REFERENCES erasure_basis_facts(sequence,ordinal) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE erasure_basis_relations (
 sequence INTEGER NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal>0),
 relation INTEGER NOT NULL CHECK(relation>0),
 predicate TEXT NOT NULL CHECK(length(predicate) BETWEEN 1 AND 64 AND instr(predicate,char(0))=0),
 target_family TEXT NOT NULL CHECK(target_family IN (
    'assertion_versions',
    'assertions',
    'atom_memberships',
    'atom_tags',
    'atom_value_profiles',
    'atoms',
    'authorization_config',
    'authorization_events',
    'client_attribution',
    'client_grant_events',
    'client_grants',
    'consolidation_group_heads',
    'consolidation_plans',
    'consolidation_reference_sets',
    'consolidation_references',
    'consolidation_selections',
    'contradiction_commands',
    'contradiction_participant_events',
    'core_metadata',
    'cutover_commits',
    'cutover_decisions',
    'cutover_inputs',
    'cutover_origins',
    'cutover_receipt_reference_sets',
    'cutover_receipt_references',
    'cutover_receipts',
    'cutover_runs',
    'embedding_generations',
    'embedding_reindex_items',
    'episode_commands',
    'episode_entries',
    'episode_entry_sources',
    'episode_heads',
    'episode_sources',
    'episodes',
    'erasure_atom_redactions',
    'erasure_atom_roots',
    'erasure_authorities',
    'erasure_copy_redactions',
    'erasure_edges',
    'erasure_fts_scrubs',
    'erasure_gc',
    'erasure_history_redactions',
    'erasure_objects',
    'erasure_operational_redactions',
    'erasure_payload_redactions',
    'erasure_procedure_redactions',
    'erasure_procedure_roots',
    'erasure_receipts',
    'erasure_restore_audits',
    'erasure_restore_closures',
    'erasure_restore_history',
    'erasure_restore_roots',
    'erasure_retained_redactions',
    'erasure_source_roots',
    'erasure_usage_outcome_redactions',
    'erasure_vector_scrubs',
    'erasure_working_context_redactions',
    'erasure_working_context_roots',
    'events',
    'evidence_assessment_basis',
    'evidence_assessments',
    'evidence_records',
    'intake_events',
    'intake_outbox',
    'knowledge_commands',
    'knowledge_current_dependencies',
    'knowledge_dependency_barriers',
    'knowledge_heads',
    'knowledge_invalidation_commands',
    'knowledge_invalidation_participants',
    'knowledge_invalidation_projection',
    'knowledge_lineage_barriers',
    'knowledge_lineage_frontier',
    'knowledge_lineage_sweep_commands',
    'knowledge_lineage_sweep_participants',
    'knowledge_parent_bindings',
    'knowledge_parent_edges',
    'knowledge_rebuild_plans',
    'knowledge_rebuild_reference_sets',
    'knowledge_rebuild_references',
    'knowledge_records',
    'knowledge_selections',
    'knowledge_source_identities',
    'knowledge_sources',
    'knowledge_versions',
    'legacy_scope_bindings',
    'maintenance_jobs',
    'membership_events',
    'memory_effect_outputs',
    'memory_effect_references',
    'memory_ingest_bindings',
    'memory_policy_candidates',
    'memory_policy_effects',
    'object_guards',
    'policy_state',
    'procedure_commands',
    'procedure_dependencies',
    'procedure_environment_commands',
    'procedure_environment_heads',
    'procedure_records',
    'procedure_versions',
    'project_registry',
    'representation_derivations',
    'representations',
    'schema_migrations',
    'scope_registry',
    'scopes',
    'selection_event_roots',
    'selection_events',
    'solo_command_initial_steps',
    'solo_command_steps',
    'solo_commands',
    'solo_compensation_receipts',
    'solo_effect_seals',
    'solo_effect_sources',
    'solo_historical_authority',
    'solo_integrity_jobs',
    'solo_integrity_steps',
    'solo_payload_redactions',
    'solo_payload_seals',
    'solo_payload_sources',
    'solo_payloads',
    'solo_preview_effects',
    'solo_preview_seals',
    'solo_previews',
    'solo_restore_dispositions',
    'solo_session_admission_seals',
    'solo_session_admissions',
    'solo_session_consumer_receipts',
    'solo_session_consumers',
    'solo_session_effects',
    'solo_session_phases',
    'solo_sessions',
    'solo_support_barriers',
    'solo_targets',
    'source_lifecycle_receipts',
    'source_retention_receipts',
    'state_authority',
    'state_checkpoint',
    'state_effects',
    'state_intake_identities',
    'state_projection',
    'state_retention_checkpoints',
    'state_retention_views',
    'supersession_commands',
    'supersession_history_captures',
    'supersession_history_record_sets',
    'supersession_history_records',
    'supersession_history_references',
    'supersession_participant_events',
    'supersession_temporal_compositions',
    'supersession_temporal_notifications',
    'supersession_temporal_roles',
    'temporal_assertions',
    'temporal_frames',
    'temporal_reviews',
    'temporal_segments',
    'usage_outcome_dependencies',
    'usage_outcomes',
    'working_context_commands',
    'working_context_dependencies',
    'working_context_records',
    'working_context_versions'
  )),
 target_native_key TEXT NOT NULL CHECK(length(CAST(target_native_key AS BLOB)) BETWEEN 1 AND 2048 AND json_valid(target_native_key) AND json_type(target_native_key)='array'),
 target_revision INTEGER NOT NULL CHECK(target_revision>=0),
 PRIMARY KEY(sequence,ordinal,relation),
 UNIQUE(sequence,ordinal,predicate,target_family,target_native_key,target_revision),
 FOREIGN KEY(sequence,ordinal) REFERENCES erasure_basis_facts(sequence,ordinal) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX erasure_basis_reverse ON erasure_basis_relations(predicate,target_family,target_native_key,target_revision,sequence,ordinal);
CREATE TABLE erasure_issuances (
 receipt_id TEXT PRIMARY KEY REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED CHECK(length(receipt_id)=36),
 version INTEGER NOT NULL CHECK(version=1),
 basis_sequence INTEGER NOT NULL REFERENCES erasure_basis_commits(sequence),
 basis_hash TEXT NOT NULL CHECK(length(basis_hash)=64 AND basis_hash NOT GLOB '*[^0-9a-f]*'),
 source_epoch INTEGER NOT NULL CHECK(source_epoch>0),
 principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
 command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
 closure_fingerprint TEXT NOT NULL CHECK(length(closure_fingerprint)=64 AND closure_fingerprint NOT GLOB '*[^0-9a-f]*'),
 intent BLOB NOT NULL CHECK(length(intent) BETWEEN 1 AND 8192),
 component_count INTEGER NOT NULL CHECK(component_count IN (3,4)),
 issuance_hash TEXT NOT NULL CHECK(length(issuance_hash)=64 AND issuance_hash NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE TABLE erasure_issuance_components (
 receipt_id TEXT NOT NULL REFERENCES erasure_issuances(receipt_id) DEFERRABLE INITIALLY DEFERRED,
 component INTEGER NOT NULL CHECK(component>0),
 kind TEXT NOT NULL CHECK(kind IN ('owner_origin','write_decision','get_decision','composition_origin')),
 byte_count INTEGER NOT NULL CHECK(byte_count>0),
 chunk_count INTEGER NOT NULL CHECK(chunk_count>0),
 component_hash TEXT NOT NULL CHECK(length(component_hash)=64 AND component_hash NOT GLOB '*[^0-9a-f]*'),
 PRIMARY KEY(receipt_id,component), UNIQUE(receipt_id,kind)
) STRICT;
CREATE TABLE erasure_issuance_chunks (
 receipt_id TEXT NOT NULL, component INTEGER NOT NULL CHECK(component>0),
 chunk INTEGER NOT NULL CHECK(chunk>0),
 bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 4096),
 PRIMARY KEY(receipt_id,component,chunk),
 FOREIGN KEY(receipt_id,component) REFERENCES erasure_issuance_components(receipt_id,component) DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TRIGGER erasure_basis_fact_insert BEFORE INSERT ON erasure_basis_facts BEGIN
 SELECT CASE WHEN NEW.sequence!=coalesce((SELECT max(sequence) FROM erasure_basis_commits),0)+1
   OR NEW.ordinal!=(SELECT count(*)+1 FROM erasure_basis_facts WHERE sequence=NEW.sequence)
   THEN RAISE(ABORT,'erasure basis fact position mismatch') END;
 SELECT CASE WHEN NEW.prior_sequence IS NULL AND (NEW.fact_version!=1 OR EXISTS(
   SELECT 1 FROM erasure_basis_facts WHERE family=NEW.family AND native_key=NEW.native_key))
   THEN RAISE(ABORT,'erasure basis founding fact mismatch') END;
 SELECT CASE WHEN NEW.prior_sequence IS NOT NULL AND NOT EXISTS(
   SELECT 1 FROM erasure_basis_facts p WHERE p.sequence=NEW.prior_sequence AND p.ordinal=NEW.prior_ordinal
   AND p.sequence<NEW.sequence AND p.family=NEW.family AND p.native_key=NEW.native_key
   AND NEW.fact_version=p.fact_version+1 AND p.sequence=(SELECT max(sequence) FROM erasure_basis_facts WHERE family=NEW.family AND native_key=NEW.native_key))
   THEN RAISE(ABORT,'erasure basis predecessor mismatch') END;
END;
CREATE TRIGGER erasure_basis_chunk_insert BEFORE INSERT ON erasure_basis_chunks BEGIN
 SELECT CASE WHEN NEW.sequence!=coalesce((SELECT max(sequence) FROM erasure_basis_commits),0)+1
   OR NEW.chunk!=(SELECT count(*)+1 FROM erasure_basis_chunks WHERE sequence=NEW.sequence AND ordinal=NEW.ordinal)
   THEN RAISE(ABORT,'erasure basis chunk position mismatch') END;
END;
CREATE TRIGGER erasure_basis_relation_insert BEFORE INSERT ON erasure_basis_relations BEGIN
 SELECT CASE WHEN NEW.sequence!=coalesce((SELECT max(sequence) FROM erasure_basis_commits),0)+1
   OR NEW.relation!=(SELECT count(*)+1 FROM erasure_basis_relations WHERE sequence=NEW.sequence AND ordinal=NEW.ordinal)
   THEN RAISE(ABORT,'erasure basis relation position mismatch') END;
END;
CREATE TRIGGER erasure_basis_commit_insert BEFORE INSERT ON erasure_basis_commits BEGIN
 SELECT CASE WHEN NEW.sequence!=coalesce((SELECT max(sequence) FROM erasure_basis_commits),0)+1
   OR (NEW.sequence=1 AND (NEW.mode!='bootstrap' OR NEW.previous_hash!='0000000000000000000000000000000000000000000000000000000000000000'))
   OR (NEW.sequence>1 AND (NEW.mode!='transition' OR NEW.previous_hash!=(SELECT commit_hash FROM erasure_basis_commits ORDER BY sequence DESC LIMIT 1)))
   THEN RAISE(ABORT,'erasure basis commit chain mismatch') END;
 SELECT CASE WHEN NEW.core_id!=(SELECT core_id FROM core_metadata) OR NEW.schema_version!=(SELECT user_version FROM pragma_user_version)
   OR NEW.source_epoch!=(SELECT epoch FROM policy_state)
   THEN RAISE(ABORT,'erasure basis commit source mismatch') END;
 SELECT CASE WHEN NEW.fact_count!=(SELECT count(*) FROM erasure_basis_facts WHERE sequence=NEW.sequence)
   OR NEW.relation_count!=(SELECT count(*) FROM erasure_basis_relations WHERE sequence=NEW.sequence)
   OR EXISTS(SELECT 1 FROM erasure_basis_chunks c WHERE c.sequence=NEW.sequence AND NOT EXISTS(SELECT 1 FROM erasure_basis_facts f WHERE f.sequence=c.sequence AND f.ordinal=c.ordinal))
   OR EXISTS(SELECT 1 FROM erasure_basis_relations r WHERE r.sequence=NEW.sequence AND NOT EXISTS(SELECT 1 FROM erasure_basis_facts f WHERE f.sequence=r.sequence AND f.ordinal=r.ordinal))
   OR EXISTS(SELECT 1 FROM erasure_basis_facts f WHERE f.sequence=NEW.sequence AND
     (f.chunk_count!=(SELECT count(*) FROM erasure_basis_chunks c WHERE c.sequence=f.sequence AND c.ordinal=f.ordinal)
     OR f.byte_count!=coalesce((SELECT sum(length(bytes)) FROM erasure_basis_chunks c WHERE c.sequence=f.sequence AND c.ordinal=f.ordinal),0)))
   THEN RAISE(ABORT,'erasure basis commit inventory mismatch') END;
END;
CREATE TRIGGER erasure_issuance_component_insert BEFORE INSERT ON erasure_issuance_components BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_issuances WHERE receipt_id=NEW.receipt_id)
   OR EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
   OR NEW.component!=(SELECT count(*)+1 FROM erasure_issuance_components WHERE receipt_id=NEW.receipt_id)
   THEN RAISE(ABORT,'erasure issuance component position mismatch') END;
END;
CREATE TRIGGER erasure_issuance_chunk_insert BEFORE INSERT ON erasure_issuance_chunks BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_issuances WHERE receipt_id=NEW.receipt_id)
   OR EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
   OR NEW.chunk!=(SELECT count(*)+1 FROM erasure_issuance_chunks WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
   THEN RAISE(ABORT,'erasure issuance chunk position mismatch') END;
END;
CREATE TRIGGER erasure_issuance_insert BEFORE INSERT ON erasure_issuances BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
   OR NOT EXISTS(SELECT 1 FROM erasure_basis_commits b WHERE b.sequence=NEW.basis_sequence
     AND b.sequence=(SELECT max(sequence) FROM erasure_basis_commits)
     AND b.commit_hash=NEW.basis_hash AND b.source_epoch=NEW.source_epoch
     AND NEW.source_epoch=(SELECT epoch FROM policy_state))
   THEN RAISE(ABORT,'erasure issuance basis mismatch') END;
 SELECT CASE WHEN NEW.component_count!=(SELECT count(*) FROM erasure_issuance_components WHERE receipt_id=NEW.receipt_id)
   OR (SELECT count(*) FROM erasure_issuance_components WHERE receipt_id=NEW.receipt_id AND kind IN ('owner_origin','write_decision','get_decision'))!=3
   OR EXISTS(SELECT 1 FROM erasure_issuance_chunks c WHERE c.receipt_id=NEW.receipt_id AND NOT EXISTS(
     SELECT 1 FROM erasure_issuance_components p WHERE p.receipt_id=c.receipt_id AND p.component=c.component))
   OR EXISTS(SELECT 1 FROM erasure_issuance_components p WHERE p.receipt_id=NEW.receipt_id AND
     (p.chunk_count!=(SELECT count(*) FROM erasure_issuance_chunks c WHERE c.receipt_id=p.receipt_id AND c.component=p.component)
     OR p.byte_count!=coalesce((SELECT sum(length(bytes)) FROM erasure_issuance_chunks c WHERE c.receipt_id=p.receipt_id AND c.component=p.component),0)))
   THEN RAISE(ABORT,'erasure issuance inventory mismatch') END;
END;
CREATE TRIGGER erasure_receipt_forward_issuance BEFORE INSERT ON erasure_receipts
WHEN EXISTS(SELECT 1 FROM erasure_basis_commits WHERE sequence=1) BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM erasure_issuances i JOIN erasure_basis_commits b ON b.sequence=i.basis_sequence
   WHERE i.receipt_id=NEW.receipt_id AND i.principal=NEW.principal AND i.command_fingerprint=NEW.command_fingerprint
   AND i.closure_fingerprint=NEW.closure_fingerprint AND NEW.policy_epoch=i.source_epoch+1 AND b.core_id=NEW.core_id
   AND b.sequence=(SELECT max(sequence) FROM erasure_basis_commits))
   THEN RAISE(ABORT,'erasure receipt issuance binding mismatch') END;
END;
CREATE TRIGGER erasure_basis_commits_update BEFORE UPDATE ON erasure_basis_commits
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_commits_delete BEFORE DELETE ON erasure_basis_commits
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_facts_update BEFORE UPDATE ON erasure_basis_facts
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_facts_delete BEFORE DELETE ON erasure_basis_facts
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_chunks_update BEFORE UPDATE ON erasure_basis_chunks
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_chunks_delete BEFORE DELETE ON erasure_basis_chunks
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_relations_update BEFORE UPDATE ON erasure_basis_relations
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_basis_relations_delete BEFORE DELETE ON erasure_basis_relations
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuances_update BEFORE UPDATE ON erasure_issuances
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuances_delete BEFORE DELETE ON erasure_issuances
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuance_components_update BEFORE UPDATE ON erasure_issuance_components
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuance_components_delete BEFORE DELETE ON erasure_issuance_components
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuance_chunks_update BEFORE UPDATE ON erasure_issuance_chunks
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_issuance_chunks_delete BEFORE DELETE ON erasure_issuance_chunks
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;

-- REPLACE deletes conflicting rows without DELETE triggers when recursive
-- triggers are disabled. Reject both explicit rowids and all declared keys.
CREATE TRIGGER erasure_basis_commits_no_replace BEFORE INSERT ON erasure_basis_commits
WHEN EXISTS(SELECT 1 FROM erasure_basis_commits WHERE rowid=NEW.rowid OR sequence=NEW.sequence)
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_basis_facts_no_replace BEFORE INSERT ON erasure_basis_facts
WHEN EXISTS(SELECT 1 FROM erasure_basis_facts WHERE rowid=NEW.rowid
 OR (sequence=NEW.sequence AND ordinal=NEW.ordinal)
 OR (sequence=NEW.sequence AND family=NEW.family AND native_key=NEW.native_key))
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_basis_chunks_no_replace BEFORE INSERT ON erasure_basis_chunks
WHEN EXISTS(SELECT 1 FROM erasure_basis_chunks WHERE rowid=NEW.rowid
 OR (sequence=NEW.sequence AND ordinal=NEW.ordinal AND chunk=NEW.chunk))
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_basis_relations_no_replace BEFORE INSERT ON erasure_basis_relations
WHEN EXISTS(SELECT 1 FROM erasure_basis_relations WHERE rowid=NEW.rowid
 OR (sequence=NEW.sequence AND ordinal=NEW.ordinal AND relation=NEW.relation)
 OR (sequence=NEW.sequence AND ordinal=NEW.ordinal AND predicate=NEW.predicate
 AND target_family=NEW.target_family AND target_native_key=NEW.target_native_key AND target_revision=NEW.target_revision))
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_issuances_no_replace BEFORE INSERT ON erasure_issuances
WHEN EXISTS(SELECT 1 FROM erasure_issuances WHERE rowid=NEW.rowid OR receipt_id=NEW.receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_issuance_components_no_replace BEFORE INSERT ON erasure_issuance_components
WHEN EXISTS(SELECT 1 FROM erasure_issuance_components WHERE rowid=NEW.rowid
 OR (receipt_id=NEW.receipt_id AND component=NEW.component)
 OR (receipt_id=NEW.receipt_id AND kind=NEW.kind))
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
CREATE TRIGGER erasure_issuance_chunks_no_replace BEFORE INSERT ON erasure_issuance_chunks
WHEN EXISTS(SELECT 1 FROM erasure_issuance_chunks WHERE rowid=NEW.rowid
 OR (receipt_id=NEW.receipt_id AND component=NEW.component AND chunk=NEW.chunk))
BEGIN SELECT RAISE(ABORT,'erasure authority replacement'); END;
