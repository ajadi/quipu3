-- TASK-094: admitted activity becomes durable Evidence before any analyzer runs.
-- Existing schema-v10 receipts stay intact; only new intake admissions are projected.
CREATE TABLE evidence_records (
    evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES intake_events(receipt_id),
    evidence_version INTEGER NOT NULL DEFAULT 1 CHECK(evidence_version=1),
    trusted_source TEXT NOT NULL,
    claimed_actor TEXT NOT NULL CHECK(json_valid(claimed_actor) AND json_type(claimed_actor)='object'),
    statement_kind TEXT NOT NULL CHECK(statement_kind IN ('unknown','observation','proposal','decision','hypothesis','correction')),
    memberships TEXT NOT NULL CHECK(json_valid(memberships) AND json_type(memberships)='array'),
    occurred_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    valid_at INTEGER,
    privacy_class TEXT NOT NULL CHECK(privacy_class='private'),
    retention_class TEXT NOT NULL CHECK(retention_class='retained')
) STRICT;
CREATE TRIGGER evidence_records_insert_only BEFORE INSERT ON evidence_records
WHEN EXISTS (SELECT 1 FROM evidence_records WHERE evidence_id=new.evidence_id) BEGIN
    SELECT RAISE(ABORT,'evidence is immutable');
END;
CREATE TRIGGER evidence_records_immutable BEFORE UPDATE ON evidence_records BEGIN
    SELECT RAISE(ABORT,'evidence is immutable');
END;
CREATE TRIGGER evidence_records_required BEFORE DELETE ON evidence_records BEGIN
    SELECT RAISE(ABORT,'evidence requires an explicit retention policy');
END;

CREATE TABLE assertions (
    assertion_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_records(evidence_id),
    source_namespace TEXT NOT NULL,
    current_version INTEGER NOT NULL CHECK(current_version BETWEEN 1 AND 1024)
) STRICT;
CREATE TRIGGER assertions_identity BEFORE UPDATE OF assertion_id,source_namespace ON assertions BEGIN
    SELECT RAISE(ABORT,'assertion identity is immutable');
END;
CREATE TRIGGER assertions_required BEFORE DELETE ON assertions BEGIN
    SELECT RAISE(ABORT,'assertion history is retained');
END;

CREATE TABLE assertion_versions (
    assertion_id TEXT NOT NULL REFERENCES assertions(assertion_id),
    version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 1024),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    supporting_roots TEXT NOT NULL CHECK(json_valid(supporting_roots) AND json_type(supporting_roots)='array'),
    opposing_roots TEXT NOT NULL CHECK(json_valid(opposing_roots) AND json_type(opposing_roots)='array'),
    parent_version INTEGER,
    status TEXT NOT NULL CHECK(status IN ('proposed','accepted')),
    interpretation TEXT NOT NULL DEFAULT '' CHECK(length(CAST(interpretation AS BLOB))<=32768),
    accepted_by TEXT,
    accepted_at INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(assertion_id,version),
    CHECK((version=1 AND parent_version IS NULL) OR (version>1 AND parent_version=version-1)),
    CHECK((status='proposed' AND accepted_by IS NULL AND accepted_at IS NULL) OR
          (status='accepted' AND accepted_by IS NOT NULL AND accepted_at IS NOT NULL)),
    FOREIGN KEY(assertion_id,parent_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE INDEX assertion_versions_evidence ON assertion_versions(evidence_id);
CREATE TRIGGER assertion_versions_insert_only BEFORE INSERT ON assertion_versions
WHEN EXISTS (SELECT 1 FROM assertion_versions WHERE assertion_id=new.assertion_id AND version=new.version) BEGIN
    SELECT RAISE(ABORT,'assertion versions are immutable');
END;
CREATE TRIGGER assertion_versions_immutable BEFORE UPDATE ON assertion_versions BEGIN
    SELECT RAISE(ABORT,'assertion versions are immutable');
END;
CREATE TRIGGER assertion_versions_required BEFORE DELETE ON assertion_versions BEGIN
    SELECT RAISE(ABORT,'assertion history is retained');
END;
