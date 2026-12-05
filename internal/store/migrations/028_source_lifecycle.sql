-- TASK-083: explicit bounded source lifecycle. Original metadata and lineage stay.
ALTER TABLE intake_events ADD COLUMN payload_state TEXT NOT NULL DEFAULT 'original'
    CHECK(payload_state IN ('original','receipt'));
CREATE TRIGGER intake_events_original_only BEFORE INSERT ON intake_events
WHEN new.payload_state!='original'
BEGIN SELECT RAISE(ABORT,'intake payload requires original admission'); END;

CREATE TABLE source_lifecycle_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK(length(receipt_id)=36),
    assertion_id TEXT NOT NULL,
    assertion_version INTEGER NOT NULL CHECK(assertion_version BETWEEN 1 AND 1024),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    operation TEXT NOT NULL CHECK(operation IN ('retain_receipt','retract')),
    reason TEXT NOT NULL CHECK((operation='retain_receipt' AND reason IN ('expired','archived')) OR (operation='retract' AND reason='source_retracted')),
    policy_id TEXT NOT NULL CHECK(policy_id='permitted-source-payload-v1'),
    policy_version INTEGER NOT NULL CHECK(policy_version=1),
    integrity_reference TEXT NOT NULL UNIQUE CHECK(length(integrity_reference)=36),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    UNIQUE(principal,command_id),
    UNIQUE(assertion_id,assertion_version,operation),
    FOREIGN KEY(assertion_id,assertion_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE INDEX source_lifecycle_evidence ON source_lifecycle_receipts(evidence_id,operation);
CREATE TRIGGER source_lifecycle_insert_only BEFORE INSERT ON source_lifecycle_receipts
WHEN EXISTS(SELECT 1 FROM source_lifecycle_receipts WHERE receipt_id=new.receipt_id OR
    (principal=new.principal AND command_id=new.command_id) OR
    (assertion_id=new.assertion_id AND assertion_version=new.assertion_version AND operation=new.operation))
BEGIN SELECT RAISE(ABORT,'source lifecycle receipts are immutable'); END;
CREATE TRIGGER source_lifecycle_binding BEFORE INSERT ON source_lifecycle_receipts
WHEN NOT EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=new.assertion_id
    AND v.version=new.assertion_version AND v.evidence_id=new.evidence_id)
BEGIN SELECT RAISE(ABORT,'source lifecycle binding is unavailable'); END;
CREATE TRIGGER source_lifecycle_immutable BEFORE UPDATE ON source_lifecycle_receipts
BEGIN SELECT RAISE(ABORT,'source lifecycle receipts are immutable'); END;
CREATE TRIGGER source_lifecycle_required BEFORE DELETE ON source_lifecycle_receipts
BEGIN SELECT RAISE(ABORT,'source lifecycle lineage is retained'); END;

DROP TRIGGER intake_events_immutable;
CREATE TRIGGER intake_events_immutable BEFORE UPDATE ON intake_events
WHEN NOT (
    old.payload_state='original' AND new.payload_state='receipt' AND
    new.rowid=old.rowid AND new.receipt_id=old.receipt_id AND new.source_namespace=old.source_namespace AND
    new.event_id=old.event_id AND new.event_type=old.event_type AND
    new.fingerprint=old.fingerprint AND new.scopes=old.scopes AND
    new.occurred_at=old.occurred_at AND new.observed_at=old.observed_at AND
    new.correlation_id IS old.correlation_id AND new.causation_id IS old.causation_id AND
    old.event_type='client.note/2' AND
    NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=old.receipt_id AND delivered_at IS NULL) AND
    NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=old.receipt_id) AND
    NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=old.receipt_id) AND
    EXISTS(SELECT 1 FROM source_lifecycle_receipts r WHERE r.evidence_id=old.receipt_id
        AND r.operation='retain_receipt' AND
        new.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id))
)
BEGIN SELECT RAISE(ABORT,'admitted intake events require an authorized retention receipt'); END;
