-- TASK-107: immutable usage observations; private until full storage acceptance.
-- Retained parent replacements use deferred FK checks, never disabled FKs.
PRAGMA defer_foreign_keys=ON;

CREATE TEMP TABLE erasure_objects_56_preserved AS SELECT receipt_id,object_kind,object_id,object_revision,binding_hash FROM erasure_objects;
DROP TRIGGER erasure_object_insert_only;
DROP TRIGGER erasure_object_immutable;
DROP TRIGGER erasure_object_required;
DROP TABLE erasure_objects;
CREATE TABLE erasure_objects (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    object_kind TEXT NOT NULL CHECK(object_kind IN ('source','evidence','assertion','atom','atom_event',
        'knowledge','knowledge_command','episode','representation','representation_derivation',
        'state_effect','state_projection','state_checkpoint','state_view','maintenance_job',
        'memory_candidate','memory_effect','selection','selection_event','history_capture','history_record',
        'contradiction_command','supersession_command','temporal','composition','composition_notification',
        'temporal_composition','cutover_receipt','cutover_decision',
        'consolidation_plan','consolidation_selection','knowledge_rebuild_plan','working_context','usage_outcome')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_56_preserved;
DROP TABLE erasure_objects_56_preserved;
CREATE TRIGGER erasure_object_insert_only BEFORE INSERT ON erasure_objects
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=new.receipt_id AND object_kind=new.object_kind
        AND object_id=new.object_id AND object_revision=new.object_revision) OR
    (SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id)>=4096
BEGIN SELECT RAISE(ABORT,'erasure closure is sealed or exceeds its bound'); END;
CREATE TRIGGER erasure_object_immutable BEFORE UPDATE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is immutable'); END;
CREATE TRIGGER erasure_object_required BEFORE DELETE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is retained'); END;

CREATE INDEX erasure_object_identity ON erasure_objects(object_kind,object_id);

-- Request, verification and receipt metadata share one physically scrubbed copy.
-- Remaining columns and witnesses contain identities, hashes and times only.
CREATE TABLE usage_outcomes (
    observation_id TEXT PRIMARY KEY NOT NULL CHECK(length(observation_id)=36),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    event_id TEXT NOT NULL UNIQUE CHECK(length(event_id)=36),
    output_id TEXT NOT NULL CHECK(length(output_id)=36),
    knowledge_id TEXT NOT NULL CHECK(length(knowledge_id)=36),
    knowledge_revision INTEGER NOT NULL CHECK(knowledge_revision>0),
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 1 AND 24576 AND json_valid(payload)),
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
    dependency_count INTEGER NOT NULL CHECK(dependency_count BETWEEN 1 AND 512),
    dependency_sha256 TEXT NOT NULL CHECK(length(dependency_sha256)=64 AND dependency_sha256 NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    UNIQUE(principal,command_id),
    CHECK(event_id!=output_id)
) STRICT;
CREATE INDEX usage_outcome_output ON usage_outcomes(output_id,recorded_at,observation_id);
CREATE TABLE usage_outcome_dependencies (
    observation_id TEXT NOT NULL REFERENCES usage_outcomes(observation_id),
    dependency_kind TEXT NOT NULL CHECK(dependency_kind IN ('evidence','assertion','knowledge','selection','selection_event')),
    dependency_id TEXT NOT NULL CHECK(length(dependency_id)=36),
    dependency_revision INTEGER NOT NULL CHECK(dependency_revision>0),
    PRIMARY KEY(observation_id,dependency_kind,dependency_id,dependency_revision)
) STRICT;
CREATE INDEX usage_outcome_dependency_identity ON usage_outcome_dependencies(dependency_kind,dependency_id,dependency_revision);

CREATE VIEW erasure_usage_outcome_copies AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'observation' AS copy_kind,
    u.observation_id AS copy_id,1 AS copy_revision
FROM erasure_objects o JOIN usage_outcomes u ON u.observation_id=o.object_id
WHERE o.object_kind='usage_outcome' AND o.object_revision=1;
CREATE TABLE erasure_usage_outcome_redactions (
    receipt_id TEXT NOT NULL,
    object_kind TEXT NOT NULL CHECK(object_kind='usage_outcome'),
    object_id TEXT NOT NULL CHECK(length(object_id)=36),
    object_revision INTEGER NOT NULL CHECK(object_revision=1),
    copy_kind TEXT NOT NULL CHECK(copy_kind='observation'),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision=1),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 1 AND 24576),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS ('{"type":"quipu.erasure-redaction/1","receipt_id":"'||receipt_id||'"}') STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_usage_outcome_redaction_insert BEFORE INSERT ON erasure_usage_outcome_redactions
WHEN NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id AND recorded_at<=NEW.redacted_at)
    OR NOT EXISTS(SELECT 1 FROM erasure_usage_outcome_copies c WHERE c.receipt_id=NEW.receipt_id
        AND c.object_kind=NEW.object_kind AND c.object_id=NEW.object_id AND c.object_revision=NEW.object_revision
        AND c.copy_kind=NEW.copy_kind AND c.copy_id=NEW.copy_id AND c.copy_revision=NEW.copy_revision)
    OR NEW.payload_bytes IS NOT (SELECT length(CAST(payload AS BLOB)) FROM usage_outcomes WHERE observation_id=NEW.copy_id)
BEGIN SELECT RAISE(ABORT,'usage redaction requires an exact sealed copy'); END;
CREATE TRIGGER erasure_usage_outcome_redaction_update BEFORE UPDATE ON erasure_usage_outcome_redactions
BEGIN SELECT RAISE(ABORT,'usage redactions are immutable'); END;
CREATE TRIGGER erasure_usage_outcome_redaction_delete BEFORE DELETE ON erasure_usage_outcome_redactions
BEGIN SELECT RAISE(ABORT,'usage redactions are retained'); END;

CREATE TRIGGER usage_outcome_insert BEFORE INSERT ON usage_outcomes
WHEN (SELECT count(*) FROM usage_outcomes)>=10000
    OR (SELECT count(*) FROM usage_outcomes WHERE principal=NEW.principal)>=1000
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='usage_outcome' AND object_id=NEW.observation_id)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE (object_kind IN ('evidence','selection_event') AND object_id=NEW.event_id)
        OR (object_kind='selection' AND object_id=NEW.output_id) OR (object_kind='knowledge' AND object_id=NEW.knowledge_id))
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=NEW.event_id)
BEGIN SELECT RAISE(ABORT,'usage requires an unsealed bounded identity'); END;
CREATE TRIGGER usage_outcome_update BEFORE UPDATE ON usage_outcomes
WHEN NEW.observation_id IS NOT OLD.observation_id OR NEW.principal IS NOT OLD.principal OR NEW.command_id IS NOT OLD.command_id
    OR NEW.event_id IS NOT OLD.event_id OR NEW.output_id IS NOT OLD.output_id OR NEW.knowledge_id IS NOT OLD.knowledge_id
    OR NEW.knowledge_revision IS NOT OLD.knowledge_revision OR NEW.command_fingerprint IS NOT OLD.command_fingerprint
    OR NEW.payload_sha256 IS NOT OLD.payload_sha256 OR NEW.recorded_at IS NOT OLD.recorded_at
    OR NEW.dependency_count IS NOT OLD.dependency_count OR NEW.dependency_sha256 IS NOT OLD.dependency_sha256
    OR NEW.payload IS OLD.payload OR NOT EXISTS(SELECT 1 FROM erasure_usage_outcome_redactions m
        WHERE m.copy_kind='observation' AND m.copy_id=OLD.observation_id AND m.copy_revision=1 AND NEW.payload=m.marker)
BEGIN SELECT RAISE(ABORT,'usage permits only sealed payload redaction'); END;
CREATE TRIGGER usage_outcome_delete BEFORE DELETE ON usage_outcomes
BEGIN SELECT RAISE(ABORT,'usage identities are retained'); END;
CREATE TRIGGER usage_outcome_dependency_insert BEFORE INSERT ON usage_outcome_dependencies
WHEN (SELECT count(*) FROM usage_outcome_dependencies WHERE observation_id=NEW.observation_id)>=512
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='usage_outcome' AND object_id=NEW.observation_id)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind=NEW.dependency_kind AND object_id=NEW.dependency_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root'
        AND NEW.dependency_kind='evidence' AND target_id=NEW.dependency_id)
BEGIN SELECT RAISE(ABORT,'usage dependency requires an unsealed bounded identity'); END;
CREATE TRIGGER usage_outcome_dependency_update BEFORE UPDATE ON usage_outcome_dependencies
BEGIN SELECT RAISE(ABORT,'usage dependencies are immutable'); END;
CREATE TRIGGER usage_outcome_dependency_delete BEFORE DELETE ON usage_outcome_dependencies
BEGIN SELECT RAISE(ABORT,'usage dependencies are retained provenance'); END;
