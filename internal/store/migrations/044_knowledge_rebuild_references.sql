-- Retain exact target, fresh sources and parents independently of queue cleanup.
-- A canonical manifest plus reverse index detects missing or rebound index rows.
-- Extend the closed erasure vocabulary transactionally, preserving sealed rows
-- and their live endpoint FKs. Schema43 and earlier history retain their bytes.
PRAGMA defer_foreign_keys=ON;
CREATE TEMP TABLE erasure_objects_44_preserved AS
    SELECT receipt_id,object_kind,object_id,object_revision,binding_hash FROM erasure_objects;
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
        'consolidation_plan','consolidation_selection','knowledge_rebuild_plan')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_44_preserved;
DROP TABLE erasure_objects_44_preserved;
CREATE INDEX erasure_object_identity ON erasure_objects(object_kind,object_id);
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

CREATE VIEW knowledge_rebuild_reference_values AS
SELECT p.principal,p.command_id,
    (SELECT json_group_array(json_object('kind',kind,'id',id,'revision',revision))
     FROM (SELECT 'knowledge' AS kind,p.target_id AS id,p.target_revision AS revision
         UNION SELECT 'assertion',json_extract(s.value,'$.assertion_id'),json_extract(s.value,'$.version')
             FROM json_each(p.plan,'$.proposal.body.sources') s
         UNION SELECT 'knowledge',json_extract(s.value,'$.knowledge_id'),json_extract(s.value,'$.revision')
             FROM json_each(p.plan,'$.proposal.body.parents') s
         ORDER BY kind,id,revision)) AS source_refs
FROM knowledge_rebuild_plans p;

CREATE TABLE knowledge_rebuild_reference_sets (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 512),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    source_refs TEXT NOT NULL CHECK(length(source_refs)<=8192 AND json_valid(source_refs)
        AND json_type(source_refs)='array' AND json_array_length(source_refs) BETWEEN 2 AND 33),
    PRIMARY KEY(principal,command_id),
    FOREIGN KEY(principal,command_id) REFERENCES knowledge_rebuild_plans(principal,command_id)
) STRICT;
CREATE TRIGGER knowledge_rebuild_reference_set_insert_only BEFORE INSERT ON knowledge_rebuild_reference_sets
WHEN EXISTS(SELECT 1 FROM knowledge_rebuild_reference_sets WHERE principal=new.principal AND command_id=new.command_id)
    OR NOT EXISTS(SELECT 1 FROM knowledge_rebuild_reference_values WHERE principal=new.principal
        AND command_id=new.command_id AND source_refs IS new.source_refs)
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference set is unbound'); END;
CREATE TRIGGER knowledge_rebuild_reference_set_immutable BEFORE UPDATE ON knowledge_rebuild_reference_sets
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference set is immutable'); END;
CREATE TRIGGER knowledge_rebuild_reference_set_retained BEFORE DELETE ON knowledge_rebuild_reference_sets
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference set is retained'); END;

CREATE TABLE knowledge_rebuild_references (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK(source_kind IN ('assertion','knowledge')),
    source_id TEXT NOT NULL CHECK(length(source_id)=36),
    source_revision INTEGER NOT NULL CHECK(source_revision BETWEEN 1 AND 1024),
    PRIMARY KEY(principal,command_id,source_kind,source_id,source_revision),
    FOREIGN KEY(principal,command_id) REFERENCES knowledge_rebuild_reference_sets(principal,command_id)
) STRICT;
CREATE INDEX knowledge_rebuild_reference_target
    ON knowledge_rebuild_references(source_kind,source_id,source_revision,principal,command_id);
CREATE TRIGGER knowledge_rebuild_reference_insert_only BEFORE INSERT ON knowledge_rebuild_references
WHEN EXISTS(SELECT 1 FROM knowledge_rebuild_references WHERE principal=new.principal AND command_id=new.command_id
    AND source_kind=new.source_kind AND source_id=new.source_id AND source_revision=new.source_revision)
    OR NOT EXISTS(SELECT 1 FROM knowledge_rebuild_reference_sets p,json_each(p.source_refs) r
        WHERE p.principal=new.principal AND p.command_id=new.command_id
        AND json_extract(r.value,'$.kind') IS new.source_kind
        AND json_extract(r.value,'$.id') IS new.source_id
        AND json_extract(r.value,'$.revision') IS new.source_revision)
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference is unbound'); END;
CREATE TRIGGER knowledge_rebuild_reference_immutable BEFORE UPDATE ON knowledge_rebuild_references
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference is immutable'); END;
CREATE TRIGGER knowledge_rebuild_reference_retained BEFORE DELETE ON knowledge_rebuild_references
BEGIN SELECT RAISE(ABORT,'Knowledge rebuild reference is retained'); END;
CREATE TRIGGER knowledge_rebuild_reference_set_publish AFTER INSERT ON knowledge_rebuild_reference_sets
BEGIN
    INSERT INTO knowledge_rebuild_references
    SELECT new.principal,new.command_id,json_extract(r.value,'$.kind'),
        json_extract(r.value,'$.id'),json_extract(r.value,'$.revision')
    FROM json_each(new.source_refs) r;
END;

INSERT INTO knowledge_rebuild_reference_sets SELECT * FROM knowledge_rebuild_reference_values;

CREATE TRIGGER knowledge_rebuild_plan_reference_publish AFTER INSERT ON knowledge_rebuild_plans
BEGIN
    INSERT INTO knowledge_rebuild_reference_sets
    SELECT principal,command_id,source_refs FROM knowledge_rebuild_reference_values
    WHERE principal=new.principal AND command_id=new.command_id;
END;
