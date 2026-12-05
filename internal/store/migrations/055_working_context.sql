-- TASK-098: revisioned recipes and complete erasure metadata.
-- Retained parent replacements use deferred FK checks, never disabled FKs.
PRAGMA defer_foreign_keys=ON;

CREATE TEMP TABLE erasure_objects_55_preserved AS SELECT receipt_id,object_kind,object_id,object_revision,binding_hash FROM erasure_objects;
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
        'consolidation_plan','consolidation_selection','knowledge_rebuild_plan','working_context')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_55_preserved;
DROP TABLE erasure_objects_55_preserved;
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

CREATE TEMP TABLE erasure_authorities_55_preserved AS SELECT receipt_id,subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities;
DROP TRIGGER erasure_authority_insert_only;
DROP TRIGGER erasure_authority_immutable;
DROP TRIGGER erasure_authority_required;
DROP TABLE erasure_authorities;
CREATE TABLE erasure_authorities (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('atom','evidence','assertion','knowledge','episode','maintenance_job','selection','working_context')),
    subject_id TEXT NOT NULL CHECK(length(subject_id)=36),
    subject_revision INTEGER NOT NULL CHECK(subject_revision>0),
    memberships TEXT NOT NULL CHECK(length(memberships)<=16384 AND json_valid(memberships) AND json_type(memberships)='array'
        AND ((subject_kind='atom' AND json_array_length(memberships)=0) OR (subject_kind!='atom' AND json_array_length(memberships) BETWEEN 1 AND 16))),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,subject_kind,subject_id,subject_revision)
) STRICT;
INSERT INTO erasure_authorities SELECT * FROM erasure_authorities_55_preserved;
DROP TABLE erasure_authorities_55_preserved;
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

CREATE TEMP TABLE erasure_restore_roots_55_preserved AS SELECT target_kind,target_id,expected_revision,history_sequence FROM erasure_restore_roots;
DROP TRIGGER erasure_restore_root_insert;
DROP TRIGGER erasure_restore_root_update;
DROP TRIGGER erasure_restore_root_delete;
DROP TABLE erasure_restore_roots;
CREATE TABLE erasure_restore_roots (
    target_kind TEXT NOT NULL CHECK(target_kind IN ('atom','source_root','working_context')),
    target_id TEXT NOT NULL CHECK(length(target_id)=36),
    expected_revision INTEGER NOT NULL CHECK(expected_revision>0 AND (target_kind!='source_root' OR expected_revision<=1024)),
    history_sequence INTEGER NOT NULL REFERENCES erasure_restore_history(sequence),
    PRIMARY KEY(target_kind,target_id)
) STRICT;
INSERT INTO erasure_restore_roots SELECT * FROM erasure_restore_roots_55_preserved;
DROP TABLE erasure_restore_roots_55_preserved;
CREATE TRIGGER erasure_restore_root_insert BEFORE INSERT ON erasure_restore_roots BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind=NEW.target_kind AND target_id=NEW.target_id)
        OR EXISTS(SELECT 1 FROM erasure_restore_history h JOIN erasure_restore_audits a ON a.audit_id=h.audit_id WHERE h.sequence=NEW.history_sequence)
        OR NOT EXISTS(SELECT 1 FROM erasure_restore_history h,json_each(h.envelope,'$.receipt.targets') t
            WHERE h.sequence=NEW.history_sequence AND json_extract(t.value,'$.kind')=NEW.target_kind
            AND json_extract(t.value,'$.id')=NEW.target_id AND json_extract(t.value,'$.expected_revision')=NEW.expected_revision)
        THEN RAISE(ABORT,'restore root requires unsealed original history') END;
END;
CREATE TRIGGER erasure_restore_root_update BEFORE UPDATE ON erasure_restore_roots
BEGIN SELECT RAISE(ABORT,'restore roots are immutable'); END;
CREATE TRIGGER erasure_restore_root_delete BEFORE DELETE ON erasure_restore_roots
BEGIN SELECT RAISE(ABORT,'restore roots are retained'); END;


-- All content-bearing recipe and command fields live in scrubbed payloads.
CREATE TABLE working_context_records (
    context_id TEXT PRIMARY KEY NOT NULL CHECK(length(context_id)=36),
    memberships TEXT NOT NULL CHECK(length(CAST(memberships AS BLOB)) BETWEEN 1 AND 16384
        AND json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
    head_revision INTEGER NOT NULL CHECK(head_revision BETWEEN 0 AND 1024),
    history_sha256 TEXT NOT NULL CHECK(length(history_sha256)=64 AND history_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL CHECK(created_at>0),
    FOREIGN KEY(context_id,head_revision) REFERENCES working_context_versions(context_id,revision) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE working_context_versions (
    context_id TEXT NOT NULL REFERENCES working_context_records(context_id) DEFERRABLE INITIALLY DEFERRED,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 1 AND 16384 AND json_valid(payload)),
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    PRIMARY KEY(context_id,revision)
) STRICT;
CREATE TABLE working_context_commands (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    context_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 1 AND 32768 AND json_valid(payload)),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    PRIMARY KEY(principal,command_id),
    UNIQUE(context_id,revision),
    FOREIGN KEY(context_id,revision) REFERENCES working_context_versions(context_id,revision)
) STRICT;
CREATE TABLE working_context_dependencies (
    context_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    dependency_kind TEXT NOT NULL CHECK(dependency_kind IN ('evidence','assertion','knowledge','atom',
        'state_effect','state_projection','state_checkpoint','state_view','representation','temporal')),
    dependency_id TEXT NOT NULL CHECK(length(dependency_id) BETWEEN 1 AND 256),
    dependency_revision INTEGER NOT NULL CHECK(dependency_revision>0),
    PRIMARY KEY(context_id,revision,dependency_kind,dependency_id,dependency_revision),
    FOREIGN KEY(context_id,revision) REFERENCES working_context_versions(context_id,revision)
) STRICT;
CREATE INDEX working_context_dependency_identity ON working_context_dependencies(dependency_kind,dependency_id,dependency_revision);

CREATE TABLE erasure_working_context_roots (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    context_id TEXT NOT NULL UNIQUE REFERENCES working_context_records(context_id),
    expected_revision INTEGER NOT NULL CHECK(expected_revision BETWEEN 1 AND 1024),
    PRIMARY KEY(receipt_id,context_id)
) STRICT;
CREATE TRIGGER erasure_working_context_root_binding BEFORE INSERT ON erasure_working_context_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
    OR EXISTS(SELECT 1 FROM erasure_working_context_roots WHERE context_id=NEW.context_id)
    OR (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=NEW.receipt_id)>=32
    OR NOT EXISTS(SELECT 1 FROM working_context_records WHERE context_id=NEW.context_id AND head_revision=NEW.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure context root requires an unsealed current identity'); END;
CREATE TRIGGER erasure_working_context_root_update BEFORE UPDATE ON erasure_working_context_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are immutable'); END;
CREATE TRIGGER erasure_working_context_root_delete BEFORE DELETE ON erasure_working_context_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are retained'); END;

CREATE VIEW erasure_working_context_copies AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'recipe' AS copy_kind,
    v.context_id AS copy_id,v.revision AS copy_revision
FROM erasure_objects o JOIN working_context_versions v ON v.context_id=o.object_id
WHERE o.object_kind='working_context'
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'command',c.context_id,c.revision
FROM erasure_objects o JOIN working_context_commands c ON c.context_id=o.object_id
WHERE o.object_kind='working_context';
CREATE TABLE erasure_working_context_redactions (
    receipt_id TEXT NOT NULL,
    object_kind TEXT NOT NULL CHECK(object_kind='working_context'),
    object_id TEXT NOT NULL CHECK(length(object_id)=36),
    object_revision INTEGER NOT NULL CHECK(object_revision BETWEEN 1 AND 1024),
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('recipe','command')),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision BETWEEN 1 AND 1024 AND copy_revision<=object_revision),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 1 AND 32768),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS ('{"type":"quipu.erasure-redaction/1","receipt_id":"'||receipt_id||'"}') STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_working_context_redaction_insert BEFORE INSERT ON erasure_working_context_redactions
WHEN NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id AND recorded_at<=NEW.redacted_at)
    OR NOT EXISTS(SELECT 1 FROM erasure_working_context_copies c WHERE c.receipt_id=NEW.receipt_id
        AND c.copy_kind=NEW.copy_kind AND c.copy_id=NEW.copy_id AND c.copy_revision=NEW.copy_revision)
    OR (NEW.copy_kind='recipe' AND NEW.payload_bytes IS NOT
        (SELECT length(CAST(payload AS BLOB)) FROM working_context_versions WHERE context_id=NEW.copy_id AND revision=NEW.copy_revision))
    OR (NEW.copy_kind='command' AND NEW.payload_bytes IS NOT
        (SELECT length(CAST(payload AS BLOB)) FROM working_context_commands WHERE context_id=NEW.copy_id AND revision=NEW.copy_revision))
BEGIN SELECT RAISE(ABORT,'context redaction requires an exact sealed copy'); END;
CREATE TRIGGER erasure_working_context_redaction_update BEFORE UPDATE ON erasure_working_context_redactions
BEGIN SELECT RAISE(ABORT,'context redactions are immutable'); END;
CREATE TRIGGER erasure_working_context_redaction_delete BEFORE DELETE ON erasure_working_context_redactions
BEGIN SELECT RAISE(ABORT,'context redactions are retained'); END;

CREATE TRIGGER working_context_record_insert BEFORE INSERT ON working_context_records
WHEN NEW.head_revision!=0 OR (SELECT count(*) FROM working_context_records)>=128
    OR NEW.history_sha256!='0000000000000000000000000000000000000000000000000000000000000000'
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM json_each(NEW.memberships) WHERE type!='text' OR length(value) NOT BETWEEN 1 AND 256)
BEGIN SELECT RAISE(ABORT,'context creation requires a bounded fresh identity'); END;
CREATE TRIGGER working_context_record_update BEFORE UPDATE ON working_context_records
WHEN NEW.context_id IS NOT OLD.context_id OR NEW.memberships IS NOT OLD.memberships OR NEW.created_at IS NOT OLD.created_at
    OR NEW.head_revision!=OLD.head_revision+1 OR NEW.history_sha256=OLD.history_sha256
    OR NOT EXISTS(SELECT 1 FROM working_context_commands WHERE context_id=NEW.context_id AND revision=NEW.head_revision)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=NEW.context_id)
BEGIN SELECT RAISE(ABORT,'context head requires an exact fresh next command'); END;
CREATE TRIGGER working_context_record_delete BEFORE DELETE ON working_context_records
BEGIN SELECT RAISE(ABORT,'context identities are retained'); END;

CREATE TRIGGER working_context_version_insert BEFORE INSERT ON working_context_versions
WHEN NOT EXISTS(SELECT 1 FROM working_context_records WHERE context_id=NEW.context_id AND head_revision=NEW.revision-1)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=NEW.context_id)
    OR json_extract(NEW.payload,'$.version') IS NOT 'working-context/v1'
    OR (NEW.revision>1 AND (
        json_extract(NEW.payload,'$.entry.project') IS NOT (SELECT json_extract(payload,'$.entry.project') FROM working_context_versions WHERE context_id=NEW.context_id AND revision=1)
        OR json_extract(NEW.payload,'$.profile.task_id') IS NOT (SELECT json_extract(payload,'$.profile.task_id') FROM working_context_versions WHERE context_id=NEW.context_id AND revision=1)
        OR json_extract(NEW.payload,'$.entry.related_scopes') IS NOT (SELECT json_extract(payload,'$.entry.related_scopes') FROM working_context_versions WHERE context_id=NEW.context_id AND revision=1)))
BEGIN SELECT RAISE(ABORT,'context version requires the fresh next revision'); END;
CREATE TRIGGER working_context_version_update BEFORE UPDATE ON working_context_versions
WHEN NEW.context_id IS NOT OLD.context_id OR NEW.revision IS NOT OLD.revision
    OR NEW.payload_sha256 IS NOT OLD.payload_sha256 OR NEW.recorded_at IS NOT OLD.recorded_at
    OR NEW.payload IS OLD.payload OR NOT EXISTS(SELECT 1 FROM erasure_working_context_redactions m
        WHERE m.copy_kind='recipe' AND m.copy_id=OLD.context_id AND m.copy_revision=OLD.revision AND NEW.payload=m.marker)
BEGIN SELECT RAISE(ABORT,'context version permits only sealed payload redaction'); END;
CREATE TRIGGER working_context_version_delete BEFORE DELETE ON working_context_versions
BEGIN SELECT RAISE(ABORT,'context revisions are retained'); END;

CREATE TRIGGER working_context_command_insert BEFORE INSERT ON working_context_commands
WHEN NOT EXISTS(SELECT 1 FROM working_context_records WHERE context_id=NEW.context_id AND head_revision=NEW.revision-1)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=NEW.context_id)
BEGIN SELECT RAISE(ABORT,'context command requires the fresh next revision'); END;
CREATE TRIGGER working_context_command_update BEFORE UPDATE ON working_context_commands
WHEN NEW.principal IS NOT OLD.principal OR NEW.command_id IS NOT OLD.command_id OR NEW.context_id IS NOT OLD.context_id
    OR NEW.revision IS NOT OLD.revision OR NEW.command_fingerprint IS NOT OLD.command_fingerprint OR NEW.recorded_at IS NOT OLD.recorded_at
    OR NEW.payload IS OLD.payload OR NOT EXISTS(SELECT 1 FROM erasure_working_context_redactions m
        WHERE m.copy_kind='command' AND m.copy_id=OLD.context_id AND m.copy_revision=OLD.revision AND NEW.payload=m.marker)
BEGIN SELECT RAISE(ABORT,'context command permits only sealed payload redaction'); END;
CREATE TRIGGER working_context_command_delete BEFORE DELETE ON working_context_commands
BEGIN SELECT RAISE(ABORT,'context command identities are retained'); END;

CREATE TRIGGER working_context_dependency_insert BEFORE INSERT ON working_context_dependencies
WHEN NOT EXISTS(SELECT 1 FROM working_context_records WHERE context_id=NEW.context_id AND head_revision=NEW.revision-1)
    OR (SELECT count(*) FROM working_context_dependencies WHERE context_id=NEW.context_id AND revision=NEW.revision)>=512
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=NEW.context_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=NEW.context_id)
BEGIN SELECT RAISE(ABORT,'context dependency requires an unsealed bounded version'); END;
CREATE TRIGGER working_context_dependency_update BEFORE UPDATE ON working_context_dependencies
BEGIN SELECT RAISE(ABORT,'context dependencies are immutable'); END;
CREATE TRIGGER working_context_dependency_delete BEFORE DELETE ON working_context_dependencies
BEGIN SELECT RAISE(ABORT,'context dependencies are retained provenance'); END;


DROP TRIGGER erasure_source_root_binding;

CREATE TRIGGER erasure_source_root_binding BEFORE INSERT ON erasure_source_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=new.source_receipt_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON a.assertion_id=v.assertion_id
        WHERE a.assertion_id=new.assertion_id AND a.current_version=new.expected_version
        AND v.version=1 AND v.evidence_id=new.source_receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure source root requires an unsealed current identity'); END;

DROP TRIGGER erasure_atom_root_binding;

CREATE TRIGGER erasure_atom_root_binding BEFORE INSERT ON erasure_atom_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=new.atom_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM atoms WHERE id=new.atom_id AND revision=new.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure atom root requires an unsealed current identity'); END;

DROP TRIGGER erasure_receipt_seal;

CREATE TRIGGER erasure_receipt_seal BEFORE INSERT ON erasure_receipts
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id OR sequence=new.sequence OR (principal=new.principal AND command_id=new.command_id)) OR
    new.target_count!=(SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id) OR
    new.object_count!=(SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id) OR
    new.edge_count!=(SELECT count(*) FROM erasure_edges WHERE receipt_id=new.receipt_id) OR
    NOT EXISTS(SELECT 1 FROM erasure_gc WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='source'
        AND o.object_id=r.source_receipt_id AND o.object_revision=1)) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='atom'
        AND o.object_id=r.atom_id AND o.object_revision=r.expected_revision))
    OR EXISTS(SELECT 1 FROM erasure_working_context_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='working_context'
        AND o.object_id=r.context_id AND o.object_revision=r.expected_revision))
BEGIN SELECT RAISE(ABORT,'erasure receipt requires a complete bounded closure'); END;
