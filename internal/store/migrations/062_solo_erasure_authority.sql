-- TASK-143: retain Solo payload authority alongside every source contributor.
PRAGMA defer_foreign_keys=ON;

CREATE TEMP TABLE erasure_authorities_62_preserved AS SELECT receipt_id,subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities;
DROP TRIGGER erasure_authority_insert_only;
DROP TRIGGER erasure_authority_immutable;
DROP TRIGGER erasure_authority_required;
DROP TABLE erasure_authorities;
CREATE TABLE erasure_authorities (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('atom','evidence','assertion','knowledge','episode','maintenance_job','selection','working_context','procedure','solo_payload')),
    subject_id TEXT NOT NULL CHECK(length(subject_id)=36),
    subject_revision INTEGER NOT NULL CHECK(subject_revision>0),
    memberships TEXT NOT NULL CHECK(length(memberships)<=16384 AND json_valid(memberships) AND json_type(memberships)='array'
        AND ((subject_kind='atom' AND json_array_length(memberships)=0) OR (subject_kind!='atom' AND json_array_length(memberships) BETWEEN 1 AND 16))),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,subject_kind,subject_id,subject_revision)
) STRICT;
INSERT INTO erasure_authorities SELECT * FROM erasure_authorities_62_preserved;
DROP TABLE erasure_authorities_62_preserved;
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
