-- TASK-105 S3a: exact receipt-bound payload exceptions. Canonical parents,
-- correction identities, memberships and original fingerprints remain intact.
-- This ledger covers only source/Evidence/Assertion payload rows; it neither
-- authorizes other copies nor establishes physical compaction or backup expiry.
CREATE TABLE erasure_payload_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('source','evidence','assertion')),
    object_id TEXT NOT NULL,
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 65536),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    PRIMARY KEY(object_kind,object_id,object_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_payload_redaction_insert BEFORE INSERT ON erasure_payload_redactions
WHEN EXISTS(SELECT 1 FROM erasure_payload_redactions WHERE object_kind=new.object_kind
        AND object_id=new.object_id AND object_revision=new.object_revision) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT (
        new.object_kind='source' AND new.object_revision=1 AND EXISTS(
            SELECT 1 FROM intake_events WHERE receipt_id=new.object_id AND
                length(CAST(envelope AS BLOB))=new.payload_bytes) OR
        new.object_kind='evidence' AND new.object_revision=1 AND EXISTS(
            SELECT 1 FROM evidence_records WHERE evidence_id=new.object_id AND
                length(CAST(claimed_actor AS BLOB))=new.payload_bytes) OR
        new.object_kind='assertion' AND EXISTS(
            SELECT 1 FROM assertion_versions WHERE assertion_id=new.object_id AND version=new.object_revision AND
                length(CAST(interpretation AS BLOB))=new.payload_bytes)
    )
BEGIN SELECT RAISE(ABORT,'payload redaction requires a sealed matching row'); END;
CREATE TRIGGER erasure_payload_redaction_immutable BEFORE UPDATE ON erasure_payload_redactions
BEGIN SELECT RAISE(ABORT,'payload redaction markers are immutable'); END;
CREATE TRIGGER erasure_payload_redaction_required BEFORE DELETE ON erasure_payload_redactions
BEGIN SELECT RAISE(ABORT,'payload redaction markers are retained'); END;

-- Keep the complete v37 source-retention exception alongside the stronger
-- explicit-erasure exception. Pending queues cannot consume the erased source
-- because S2 checks the immutable identity before opening its body.
DROP TRIGGER intake_events_immutable;
CREATE TRIGGER intake_events_immutable BEFORE UPDATE ON intake_events
WHEN NOT (
    new.rowid=old.rowid AND new.receipt_id=old.receipt_id AND new.source_namespace=old.source_namespace AND
    new.event_id=old.event_id AND new.event_type=old.event_type AND
    new.fingerprint=old.fingerprint AND new.scopes=old.scopes AND
    new.occurred_at=old.occurred_at AND new.observed_at=old.observed_at AND
    new.correlation_id IS old.correlation_id AND new.causation_id IS old.causation_id AND
    new.payload_state='receipt' AND (
        EXISTS(SELECT 1 FROM erasure_payload_redactions m WHERE m.object_kind='source'
            AND m.object_id=old.receipt_id AND m.object_revision=1 AND new.envelope=m.marker) OR
        (old.payload_state='original' AND
        NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=old.receipt_id AND delivered_at IS NULL) AND (
            (old.event_type='client.note/2' AND
            NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=old.receipt_id) AND
            NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=old.receipt_id) AND
            EXISTS(SELECT 1 FROM source_lifecycle_receipts r WHERE r.evidence_id=old.receipt_id AND r.operation='retain_receipt' AND
                new.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id))) OR
            EXISTS(SELECT 1 FROM source_retention_receipts r WHERE r.evidence_id=old.receipt_id AND r.operation='delete' AND
                new.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id) AND
                (old.event_type!='state.change/1' OR r.state_horizon>=old.rowid))
        ))
    )
)
BEGIN SELECT RAISE(ABORT,'admitted intake events require an authorized retention or erasure receipt'); END;

DROP TRIGGER evidence_records_immutable;
CREATE TRIGGER evidence_records_immutable BEFORE UPDATE ON evidence_records
WHEN NOT (
    new.rowid=old.rowid AND new.evidence_id=old.evidence_id AND new.evidence_version=old.evidence_version AND
    new.trusted_source=old.trusted_source AND new.statement_kind=old.statement_kind AND
    new.memberships=old.memberships AND new.occurred_at=old.occurred_at AND new.observed_at=old.observed_at AND
    new.valid_at IS old.valid_at AND new.privacy_class=old.privacy_class AND new.retention_class=old.retention_class AND
    EXISTS(SELECT 1 FROM erasure_payload_redactions m WHERE m.object_kind='evidence'
        AND m.object_id=old.evidence_id AND m.object_revision=1 AND new.claimed_actor=m.marker)
)
BEGIN SELECT RAISE(ABORT,'evidence records require a matching payload redaction'); END;

DROP TRIGGER assertion_versions_immutable;
CREATE TRIGGER assertion_versions_immutable BEFORE UPDATE ON assertion_versions
WHEN NOT (
    new.rowid=old.rowid AND new.assertion_id=old.assertion_id AND new.version=old.version AND
    new.evidence_id=old.evidence_id AND new.supporting_roots=old.supporting_roots AND new.opposing_roots=old.opposing_roots AND
    new.parent_version IS old.parent_version AND new.status=old.status AND new.accepted_by IS old.accepted_by AND
    new.accepted_at IS old.accepted_at AND new.created_at=old.created_at AND
    EXISTS(SELECT 1 FROM erasure_payload_redactions m WHERE m.object_kind='assertion'
        AND m.object_id=old.assertion_id AND m.object_revision=old.version AND new.interpretation=m.marker)
)
BEGIN SELECT RAISE(ABORT,'assertion versions require a matching payload redaction'); END;
