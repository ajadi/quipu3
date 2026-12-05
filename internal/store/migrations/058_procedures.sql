-- TASK-108: bounded immutable procedure candidates; private until full acceptance.
-- Retained parent replacements use deferred FK checks, never disabled FKs.
PRAGMA defer_foreign_keys=ON;

CREATE TEMP TABLE erasure_objects_58_preserved AS SELECT receipt_id,object_kind,object_id,object_revision,binding_hash FROM erasure_objects;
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
        'consolidation_plan','consolidation_selection','knowledge_rebuild_plan','working_context','usage_outcome','procedure')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_58_preserved;
DROP TABLE erasure_objects_58_preserved;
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
CREATE TEMP TABLE erasure_authorities_58_preserved AS SELECT receipt_id,subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities;
DROP TRIGGER erasure_authority_insert_only;
DROP TRIGGER erasure_authority_immutable;
DROP TRIGGER erasure_authority_required;
DROP TABLE erasure_authorities;
CREATE TABLE erasure_authorities (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('atom','evidence','assertion','knowledge','episode','maintenance_job','selection','working_context','procedure')),
    subject_id TEXT NOT NULL CHECK(length(subject_id)=36),
    subject_revision INTEGER NOT NULL CHECK(subject_revision>0),
    memberships TEXT NOT NULL CHECK(length(memberships)<=16384 AND json_valid(memberships) AND json_type(memberships)='array'
        AND ((subject_kind='atom' AND json_array_length(memberships)=0) OR (subject_kind!='atom' AND json_array_length(memberships) BETWEEN 1 AND 16))),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,subject_kind,subject_id,subject_revision)
) STRICT;
INSERT INTO erasure_authorities SELECT * FROM erasure_authorities_58_preserved;
DROP TABLE erasure_authorities_58_preserved;
CREATE TRIGGER erasure_authority_insert_only BEFORE INSERT ON erasure_authorities
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_authorities WHERE receipt_id=new.receipt_id AND subject_kind=new.subject_kind
        AND subject_id=new.subject_id AND subject_revision=new.subject_revision) OR
    (SELECT count(*) FROM erasure_authorities WHERE receipt_id=new.receipt_id)>=4096
BEGIN SELECT RAISE(ABORT,'erasure authority is sealed or exceeds its bound'); END;
CREATE TRIGGER erasure_authority_immutable BEFORE UPDATE ON erasure_authorities
BEGIN SELECT RAISE(ABORT,'erasure authority is immutable'); END;
CREATE TRIGGER erasure_authority_required BEFORE DELETE ON erasure_authorities
BEGIN SELECT RAISE(ABORT,'erasure authority is retained'); END;

-- All content-bearing recipe and command fields live in scrubbed payloads.
CREATE TABLE procedure_records (
    candidate_id TEXT PRIMARY KEY NOT NULL CHECK(length(candidate_id)=36),
    memberships TEXT NOT NULL CHECK(length(CAST(memberships AS BLOB)) BETWEEN 1 AND 32768
        AND json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
    head_revision INTEGER NOT NULL CHECK(head_revision BETWEEN 0 AND 32),
    history_sha256 TEXT NOT NULL CHECK(length(history_sha256)=64 AND history_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL CHECK(created_at>0),
    FOREIGN KEY(candidate_id,head_revision) REFERENCES procedure_versions(candidate_id,revision) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE procedure_versions (
    candidate_id TEXT NOT NULL REFERENCES procedure_records(candidate_id) DEFERRABLE INITIALLY DEFERRED,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 32),
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 1 AND 32768 AND json_valid(payload)),
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    PRIMARY KEY(candidate_id,revision)
) STRICT;
CREATE TABLE procedure_commands (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    candidate_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 1 AND 32768 AND json_valid(payload)),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    PRIMARY KEY(principal,command_id),
    UNIQUE(candidate_id,revision),
    FOREIGN KEY(candidate_id,revision) REFERENCES procedure_versions(candidate_id,revision)
) STRICT;
CREATE TABLE procedure_dependencies (
    candidate_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    dependency_kind TEXT NOT NULL CHECK(dependency_kind IN ('evidence','assertion','knowledge',
        'selection','selection_event','episode','usage_outcome')),
    dependency_id TEXT NOT NULL CHECK(length(dependency_id) BETWEEN 1 AND 256),
    dependency_revision INTEGER NOT NULL CHECK(dependency_revision>0),
    PRIMARY KEY(candidate_id,revision,dependency_kind,dependency_id,dependency_revision),
    FOREIGN KEY(candidate_id,revision) REFERENCES procedure_versions(candidate_id,revision)
) STRICT;
CREATE INDEX procedure_dependency_identity ON procedure_dependencies(dependency_kind,dependency_id,dependency_revision);

CREATE VIEW erasure_procedure_copies AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'recipe' AS copy_kind,
    v.candidate_id AS copy_id,v.revision AS copy_revision
FROM erasure_objects o JOIN procedure_versions v ON v.candidate_id=o.object_id
WHERE o.object_kind='procedure'
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'command',c.candidate_id,c.revision
FROM erasure_objects o JOIN procedure_commands c ON c.candidate_id=o.object_id
WHERE o.object_kind='procedure';
CREATE TABLE erasure_procedure_redactions (
    receipt_id TEXT NOT NULL,
    object_kind TEXT NOT NULL CHECK(object_kind='procedure'),
    object_id TEXT NOT NULL CHECK(length(object_id)=36),
    object_revision INTEGER NOT NULL CHECK(object_revision BETWEEN 1 AND 32),
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('recipe','command')),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision BETWEEN 1 AND 32 AND copy_revision<=object_revision),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 1 AND 32768),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS ('{"type":"quipu.erasure-redaction/1","receipt_id":"'||receipt_id||'"}') STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_procedure_redaction_insert BEFORE INSERT ON erasure_procedure_redactions
WHEN EXISTS(SELECT 1 FROM erasure_procedure_redactions WHERE copy_kind=NEW.copy_kind AND copy_id=NEW.copy_id AND copy_revision=NEW.copy_revision)
    OR NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id AND recorded_at<=NEW.redacted_at)
    OR NOT EXISTS(SELECT 1 FROM erasure_procedure_copies c WHERE c.receipt_id=NEW.receipt_id
        AND c.copy_kind=NEW.copy_kind AND c.copy_id=NEW.copy_id AND c.copy_revision=NEW.copy_revision)
    OR (NEW.copy_kind='recipe' AND NEW.payload_bytes IS NOT
        (SELECT length(CAST(payload AS BLOB)) FROM procedure_versions WHERE candidate_id=NEW.copy_id AND revision=NEW.copy_revision))
    OR (NEW.copy_kind='command' AND NEW.payload_bytes IS NOT
        (SELECT length(CAST(payload AS BLOB)) FROM procedure_commands WHERE candidate_id=NEW.copy_id AND revision=NEW.copy_revision))
BEGIN SELECT RAISE(ABORT,'procedure redaction requires an exact sealed copy'); END;
CREATE TRIGGER erasure_procedure_redaction_update BEFORE UPDATE ON erasure_procedure_redactions
BEGIN SELECT RAISE(ABORT,'procedure redactions are immutable'); END;
CREATE TRIGGER erasure_procedure_redaction_delete BEFORE DELETE ON erasure_procedure_redactions
BEGIN SELECT RAISE(ABORT,'procedure redactions are retained'); END;

CREATE TRIGGER procedure_record_insert BEFORE INSERT ON procedure_records
WHEN EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id)
    OR NEW.head_revision!=0 OR (SELECT count(*) FROM procedure_records)>=128
    OR NEW.history_sha256!='0000000000000000000000000000000000000000000000000000000000000000'
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM json_each(NEW.memberships) WHERE type!='text' OR length(value) NOT BETWEEN 1 AND 256)
BEGIN SELECT RAISE(ABORT,'procedure creation requires a bounded fresh identity'); END;
CREATE TRIGGER procedure_record_update BEFORE UPDATE ON procedure_records
WHEN NEW.candidate_id IS NOT OLD.candidate_id OR NEW.memberships IS NOT OLD.memberships OR NEW.created_at IS NOT OLD.created_at
    OR NEW.head_revision!=OLD.head_revision+1 OR NEW.history_sha256=OLD.history_sha256
    OR NOT EXISTS(SELECT 1 FROM procedure_commands WHERE candidate_id=NEW.candidate_id AND revision=NEW.head_revision)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
BEGIN SELECT RAISE(ABORT,'procedure head requires an exact fresh next command'); END;
CREATE TRIGGER procedure_record_delete BEFORE DELETE ON procedure_records
BEGIN SELECT RAISE(ABORT,'procedure identities are retained'); END;

CREATE TRIGGER procedure_version_insert BEFORE INSERT ON procedure_versions
WHEN EXISTS(SELECT 1 FROM procedure_versions WHERE candidate_id=NEW.candidate_id AND revision=NEW.revision)
    OR NOT EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id AND head_revision=NEW.revision-1)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
    OR json_extract(NEW.payload,'$.version') IS NOT 1
    OR json_extract(NEW.payload,'$.state') IS NOT 'candidate'
    OR (NEW.revision>1 AND json_extract(NEW.payload,'$.body.environment.project') IS NOT
        (SELECT json_extract(payload,'$.body.environment.project') FROM procedure_versions WHERE candidate_id=NEW.candidate_id AND revision=1))
BEGIN SELECT RAISE(ABORT,'procedure version requires the fresh next revision'); END;
CREATE TRIGGER procedure_version_update BEFORE UPDATE ON procedure_versions
WHEN NEW.candidate_id IS NOT OLD.candidate_id OR NEW.revision IS NOT OLD.revision
    OR NEW.payload_sha256 IS NOT OLD.payload_sha256 OR NEW.recorded_at IS NOT OLD.recorded_at
    OR NEW.payload IS OLD.payload OR NOT EXISTS(SELECT 1 FROM erasure_procedure_redactions m
        WHERE m.copy_kind='recipe' AND m.copy_id=OLD.candidate_id AND m.copy_revision=OLD.revision AND NEW.payload=m.marker)
BEGIN SELECT RAISE(ABORT,'procedure version permits only sealed payload redaction'); END;
CREATE TRIGGER procedure_version_delete BEFORE DELETE ON procedure_versions
BEGIN SELECT RAISE(ABORT,'procedure revisions are retained'); END;

CREATE TRIGGER procedure_command_insert BEFORE INSERT ON procedure_commands
WHEN EXISTS(SELECT 1 FROM procedure_commands WHERE (principal=NEW.principal AND command_id=NEW.command_id) OR (candidate_id=NEW.candidate_id AND revision=NEW.revision))
    OR NOT EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id AND head_revision=NEW.revision-1)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
BEGIN SELECT RAISE(ABORT,'procedure command requires the fresh next revision'); END;
CREATE TRIGGER procedure_command_update BEFORE UPDATE ON procedure_commands
WHEN NEW.principal IS NOT OLD.principal OR NEW.command_id IS NOT OLD.command_id OR NEW.candidate_id IS NOT OLD.candidate_id
    OR NEW.revision IS NOT OLD.revision OR NEW.command_fingerprint IS NOT OLD.command_fingerprint OR NEW.recorded_at IS NOT OLD.recorded_at
    OR NEW.payload IS OLD.payload OR NOT EXISTS(SELECT 1 FROM erasure_procedure_redactions m
        WHERE m.copy_kind='command' AND m.copy_id=OLD.candidate_id AND m.copy_revision=OLD.revision AND NEW.payload=m.marker)
BEGIN SELECT RAISE(ABORT,'procedure command permits only sealed payload redaction'); END;
CREATE TRIGGER procedure_command_delete BEFORE DELETE ON procedure_commands
BEGIN SELECT RAISE(ABORT,'procedure command identities are retained'); END;

CREATE TRIGGER procedure_dependency_insert BEFORE INSERT ON procedure_dependencies
WHEN EXISTS(SELECT 1 FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=NEW.revision AND dependency_kind=NEW.dependency_kind AND dependency_id=NEW.dependency_id AND dependency_revision=NEW.dependency_revision)
    OR NOT EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id AND head_revision=NEW.revision-1)
    OR (SELECT count(*) FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=NEW.revision)>=2048
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
BEGIN SELECT RAISE(ABORT,'procedure dependency requires an unsealed bounded version'); END;
CREATE TRIGGER procedure_dependency_update BEFORE UPDATE ON procedure_dependencies
BEGIN SELECT RAISE(ABORT,'procedure dependencies are immutable'); END;
CREATE TRIGGER procedure_dependency_delete BEFORE DELETE ON procedure_dependencies
BEGIN SELECT RAISE(ABORT,'procedure dependencies are retained provenance'); END;


