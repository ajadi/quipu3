-- TASK-105 S3b: receipt-bound redaction of structured payload copies. Keep all
-- canonical identities, original fingerprints, dependencies and head metadata.
CREATE INDEX erasure_edges_child ON erasure_edges(receipt_id,child_kind,child_id,child_revision);
CREATE VIEW erasure_structured_copies(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision) AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'knowledge',v.knowledge_id,v.revision
FROM erasure_objects o JOIN knowledge_versions v ON o.object_kind='knowledge' AND v.knowledge_id=o.object_id AND v.revision=o.object_revision
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'knowledge_command',c.knowledge_id,c.revision
FROM erasure_objects o JOIN erasure_edges e ON e.receipt_id=o.receipt_id AND e.child_kind=o.object_kind
    AND e.child_id=o.object_id AND e.child_revision=o.object_revision AND e.parent_kind='knowledge'
JOIN knowledge_versions v ON v.knowledge_id=e.parent_id AND v.revision=e.parent_revision
JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision
    AND c.principal=v.principal AND c.command_id=v.command_id
WHERE o.object_kind='knowledge_command' AND o.object_revision=c.revision
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'representation',r.representation_id,r.revision
FROM erasure_objects o JOIN representations r ON o.object_kind='representation' AND r.representation_id=o.object_id AND r.revision=o.object_revision
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'representation_derivation',d.representation_id,r.revision
FROM erasure_objects o JOIN representations r ON o.object_kind='representation_derivation' AND r.representation_id=o.object_id AND r.revision=o.object_revision
JOIN representation_derivations d ON d.representation_id=r.representation_id
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'episode_header',e.episode_id,1
FROM erasure_objects o JOIN episodes e ON o.object_kind='episode' AND o.object_revision=1 AND e.episode_id=o.object_id
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'episode_entry',e.episode_id,e.sequence+1
FROM erasure_objects o JOIN episode_entries e ON o.object_kind='episode' AND e.episode_id=o.object_id AND e.sequence+1=o.object_revision;

CREATE TABLE erasure_copy_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('knowledge','knowledge_command','representation','representation_derivation','episode')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('knowledge','knowledge_command','representation','representation_derivation','episode_header','episode_entry')),
    copy_id TEXT NOT NULL CHECK(length(copy_id) BETWEEN 1 AND 256),
    copy_revision INTEGER NOT NULL CHECK(copy_revision=object_revision),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 131072),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_copy_redaction_insert BEFORE INSERT ON erasure_copy_redactions
WHEN EXISTS(SELECT 1 FROM erasure_copy_redactions WHERE copy_kind=new.copy_kind AND copy_id=new.copy_id AND copy_revision=new.copy_revision) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT EXISTS(SELECT 1 FROM erasure_structured_copies c WHERE c.receipt_id=new.receipt_id AND c.object_kind=new.object_kind
        AND c.object_id=new.object_id AND c.object_revision=new.object_revision AND c.copy_kind=new.copy_kind
        AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision) OR NOT (
    new.copy_kind='knowledge' AND EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=new.copy_id AND revision=new.copy_revision
        AND length(CAST(body AS BLOB))=new.payload_bytes) OR
    new.copy_kind='knowledge_command' AND EXISTS(SELECT 1 FROM knowledge_commands WHERE knowledge_id=new.copy_id AND revision=new.copy_revision
        AND length(CAST(request AS BLOB))=new.payload_bytes) OR
    new.copy_kind='representation' AND EXISTS(SELECT 1 FROM representations WHERE representation_id=new.copy_id AND revision=new.copy_revision
        AND length(CAST(body AS BLOB))=new.payload_bytes) OR
    new.copy_kind='representation_derivation' AND EXISTS(SELECT 1 FROM representation_derivations WHERE representation_id=new.copy_id
        AND length(CAST(intent AS BLOB))+length(CAST(binding AS BLOB))=new.payload_bytes) OR
    new.copy_kind='episode_header' AND EXISTS(SELECT 1 FROM episodes WHERE episode_id=new.copy_id AND new.copy_revision=1
        AND length(CAST(header AS BLOB))=new.payload_bytes) OR
    new.copy_kind='episode_entry' AND EXISTS(SELECT 1 FROM episode_entries WHERE episode_id=new.copy_id AND sequence+1=new.copy_revision
        AND length(CAST(entry AS BLOB))=new.payload_bytes))
BEGIN SELECT RAISE(ABORT,'structured redaction requires a sealed matching copy'); END;
CREATE TRIGGER erasure_copy_redaction_immutable BEFORE UPDATE ON erasure_copy_redactions
BEGIN SELECT RAISE(ABORT,'structured redaction markers are immutable'); END;
CREATE TRIGGER erasure_copy_redaction_required BEFORE DELETE ON erasure_copy_redactions
BEGIN SELECT RAISE(ABORT,'structured redaction markers are retained'); END;

DROP TRIGGER knowledge_versions_immutable;
CREATE TRIGGER knowledge_versions_immutable BEFORE UPDATE ON knowledge_versions WHEN NOT (
    new.rowid=old.rowid AND new.knowledge_id=old.knowledge_id AND new.revision=old.revision AND new.parent_revision=old.parent_revision AND
    new.derivation_revision=old.derivation_revision AND new.operation=old.operation AND new.principal=old.principal AND new.command_id=old.command_id AND
    new.status=old.status AND new.body_hash=old.body_hash AND new.sources_hash=old.sources_hash AND new.accepted_by=old.accepted_by AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='knowledge' AND m.copy_id=old.knowledge_id AND m.copy_revision=old.revision AND new.body=m.marker))
BEGIN SELECT RAISE(ABORT,'Knowledge versions require a matching payload redaction'); END;
DROP TRIGGER knowledge_commands_immutable;
CREATE TRIGGER knowledge_commands_immutable BEFORE UPDATE ON knowledge_commands WHEN NOT (
    new.rowid=old.rowid AND new.principal=old.principal AND new.command_id=old.command_id AND new.knowledge_id=old.knowledge_id AND
    new.revision=old.revision AND new.operation=old.operation AND new.fingerprint=old.fingerprint AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='knowledge_command' AND m.copy_id=old.knowledge_id AND m.copy_revision=old.revision AND new.request=m.marker))
BEGIN SELECT RAISE(ABORT,'Knowledge commands require a matching payload redaction'); END;
DROP TRIGGER representations_immutable;
CREATE TRIGGER representations_immutable BEFORE UPDATE ON representations WHEN NOT (
    new.rowid=old.rowid AND new.representation_id=old.representation_id AND new.knowledge_id=old.knowledge_id AND new.revision=old.revision AND
    new.actor=old.actor AND new.command_id=old.command_id AND new.fingerprint=old.fingerprint AND new.body_hash=old.body_hash AND new.binding_hash=old.binding_hash AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='representation' AND m.copy_id=old.representation_id AND m.copy_revision=old.revision AND
        new.body=json_set(m.marker,'$.selection_summary',json_array(json(m.marker)),'$.applicable_detail',json_array(json(m.marker)))))
BEGIN SELECT RAISE(ABORT,'Representations require a matching payload redaction'); END;
DROP TRIGGER representation_derivations_immutable;
CREATE TRIGGER representation_derivations_immutable BEFORE UPDATE ON representation_derivations WHEN NOT (
    new.rowid=old.rowid AND new.representation_id=old.representation_id AND new.binding_hash=old.binding_hash AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='representation_derivation' AND m.copy_id=old.representation_id AND
        new.intent=m.marker AND new.binding=json_set(m.marker,'$.sources',json_array(json(m.marker)))))
BEGIN SELECT RAISE(ABORT,'Representation derivations require a matching payload redaction'); END;
DROP TRIGGER episodes_immutable;
CREATE TRIGGER episodes_immutable BEFORE UPDATE ON episodes WHEN NOT (
    new.rowid=old.rowid AND new.episode_id=old.episode_id AND new.creator=old.creator AND new.command_id=old.command_id AND new.memberships=old.memberships AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='episode_header' AND m.copy_id=old.episode_id AND m.copy_revision=1 AND new.header=m.marker))
BEGIN SELECT RAISE(ABORT,'Episode headers require a matching payload redaction'); END;
DROP TRIGGER episode_entries_immutable;
CREATE TRIGGER episode_entries_immutable BEFORE UPDATE ON episode_entries WHEN NOT (
    new.rowid=old.rowid AND new.episode_id=old.episode_id AND new.sequence=old.sequence AND new.entry_id=old.entry_id AND
    new.principal=old.principal AND new.command_id=old.command_id AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_copy_redactions m WHERE m.copy_kind='episode_entry' AND m.copy_id=old.episode_id AND m.copy_revision=old.sequence+1 AND
        new.entry=json_set(m.marker,'$.entry_id',old.entry_id)))
BEGIN SELECT RAISE(ABORT,'Episode entries require a matching payload redaction'); END;
