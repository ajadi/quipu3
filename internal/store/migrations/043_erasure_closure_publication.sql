-- TASK-105 S2i: reconcile the closed metadata vocabulary without rewriting
-- schema 38 or weakening its retained identities. Endpoint FKs stay enabled;
-- defer their check only across this transactional replacement of their parent.
PRAGMA defer_foreign_keys=ON;
CREATE TEMP TABLE erasure_objects_43_preserved AS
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
        'consolidation_plan','consolidation_selection')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_43_preserved;
DROP TABLE erasure_objects_43_preserved;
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

-- A new receipt seals the closure and invalidates previously issued decisions
-- in the same transaction. Existing receipts and their recorded epochs survive.
-- Old receipts have no typed manifest and cannot be retried by fabricating one.
CREATE TABLE erasure_authorities (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('atom','evidence','assertion','knowledge','episode','maintenance_job','selection')),
    subject_id TEXT NOT NULL CHECK(length(subject_id)=36),
    subject_revision INTEGER NOT NULL CHECK(subject_revision>0),
    memberships TEXT NOT NULL CHECK(length(memberships)<=16384 AND json_valid(memberships) AND json_type(memberships)='array'
        AND ((subject_kind='atom' AND json_array_length(memberships)=0) OR (subject_kind!='atom' AND json_array_length(memberships) BETWEEN 1 AND 16))),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,subject_kind,subject_id,subject_revision)
) STRICT;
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
CREATE TRIGGER erasure_receipt_epoch_binding BEFORE INSERT ON erasure_receipts
WHEN new.policy_epoch!=(SELECT epoch+1 FROM policy_state WHERE singleton=1) OR
    NOT EXISTS(SELECT 1 FROM erasure_authorities WHERE receipt_id=new.receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure receipt requires fresh authority and the next policy epoch'); END;
CREATE TRIGGER erasure_receipt_publish_epoch AFTER INSERT ON erasure_receipts
BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
