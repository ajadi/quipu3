-- TASK-082: routine retention keeps identity, restrictions and independent Knowledge.
-- Legacy v1 receipts remain byte-for-byte intact; explicit erasure belongs to TASK-105.
CREATE TABLE source_retention_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK(length(receipt_id)=36),
    assertion_id TEXT NOT NULL,
    assertion_version INTEGER NOT NULL CHECK(assertion_version BETWEEN 1 AND 1024),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    operation TEXT NOT NULL CHECK(operation IN ('age','archive','expire','delete')),
    reason TEXT NOT NULL CHECK((operation='age' AND reason='retrieval_aging') OR
        (operation='archive' AND reason='routine_archive') OR
        (operation='expire' AND reason='retention_expired') OR
        (operation='delete' AND reason='payload_deleted')),
    policy_id TEXT NOT NULL CHECK(policy_id='source-retention-v2'),
    policy_version INTEGER NOT NULL CHECK(policy_version=2),
    integrity_reference TEXT NOT NULL UNIQUE CHECK(length(integrity_reference)=36),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    state_horizon INTEGER NOT NULL CHECK(state_horizon>=0),
    UNIQUE(principal,command_id), UNIQUE(assertion_id,assertion_version,operation),
    FOREIGN KEY(assertion_id,assertion_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE INDEX source_retention_evidence ON source_retention_receipts(evidence_id,operation);
CREATE TRIGGER source_retention_insert_only BEFORE INSERT ON source_retention_receipts
WHEN EXISTS(SELECT 1 FROM source_retention_receipts WHERE receipt_id=new.receipt_id OR
    (principal=new.principal AND command_id=new.command_id) OR
    (assertion_id=new.assertion_id AND assertion_version=new.assertion_version AND operation=new.operation)) OR
    EXISTS(SELECT 1 FROM source_lifecycle_receipts WHERE receipt_id=new.receipt_id OR
        integrity_reference=new.integrity_reference OR (principal=new.principal AND command_id=new.command_id))
BEGIN SELECT RAISE(ABORT,'source retention command is immutable'); END;
CREATE TRIGGER source_lifecycle_retention_collision BEFORE INSERT ON source_lifecycle_receipts
WHEN EXISTS(SELECT 1 FROM source_retention_receipts WHERE receipt_id=new.receipt_id OR
    integrity_reference=new.integrity_reference OR (principal=new.principal AND command_id=new.command_id))
BEGIN SELECT RAISE(ABORT,'source retention command is immutable'); END;
CREATE TRIGGER source_retention_binding BEFORE INSERT ON source_retention_receipts
WHEN NOT EXISTS(SELECT 1 FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id
    WHERE v.assertion_id=new.assertion_id AND v.version=new.assertion_version
    AND a.current_version=v.version AND v.evidence_id=new.evidence_id) OR
    (new.operation!='age' AND EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=new.evidence_id AND delivered_at IS NULL)) OR
    EXISTS(SELECT 1 FROM source_lifecycle_receipts WHERE evidence_id=new.evidence_id AND operation IN ('retract','retain_receipt')) OR
    EXISTS(SELECT 1 FROM source_retention_receipts WHERE evidence_id=new.evidence_id AND
        CASE operation WHEN 'age' THEN 1 WHEN 'archive' THEN 2 WHEN 'expire' THEN 3 ELSE 4 END >=
        CASE new.operation WHEN 'age' THEN 1 WHEN 'archive' THEN 2 WHEN 'expire' THEN 3 ELSE 4 END) OR
    (new.state_horizon>0 AND new.operation NOT IN ('expire','delete'))
BEGIN SELECT RAISE(ABORT,'source retention binding or order is unavailable'); END;
CREATE TRIGGER source_retention_immutable BEFORE UPDATE ON source_retention_receipts
BEGIN SELECT RAISE(ABORT,'source retention receipts are immutable'); END;
CREATE TRIGGER source_retention_required BEFORE DELETE ON source_retention_receipts
BEGIN SELECT RAISE(ABORT,'source retention lineage is retained'); END;

CREATE TABLE state_retention_checkpoints (
    horizon_sequence INTEGER PRIMARY KEY CHECK(horizon_sequence>0),
    view_count INTEGER NOT NULL CHECK(view_count BETWEEN 0 AND 256),
    content_bytes INTEGER NOT NULL CHECK(content_bytes BETWEEN 0 AND 65536),
    bindings_hash TEXT NOT NULL CHECK(length(bindings_hash)=64 AND bindings_hash NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0)
) STRICT;
CREATE TRIGGER state_retention_checkpoint_insert_only BEFORE INSERT ON state_retention_checkpoints
WHEN EXISTS(SELECT 1 FROM state_retention_checkpoints WHERE horizon_sequence=new.horizon_sequence) OR
    new.horizon_sequence!=(SELECT sequence FROM state_checkpoint WHERE singleton=1) OR
    new.horizon_sequence<=(SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1)
BEGIN SELECT RAISE(ABORT,'state retention checkpoint requires the processed cursor'); END;
CREATE TRIGGER state_retention_checkpoint_immutable BEFORE UPDATE ON state_retention_checkpoints
BEGIN SELECT RAISE(ABORT,'state retention checkpoint is immutable'); END;
CREATE TRIGGER state_retention_checkpoint_required BEFORE DELETE ON state_retention_checkpoints
WHEN old.horizon_sequence=(SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1)
BEGIN SELECT RAISE(ABORT,'active state retention checkpoint is required'); END;

CREATE TABLE state_retention_views (
    horizon_sequence INTEGER NOT NULL REFERENCES state_retention_checkpoints(horizon_sequence),
    project_scope TEXT NOT NULL, kind TEXT NOT NULL, entity_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    source_sequence INTEGER NOT NULL REFERENCES state_effects(sequence),
    payload TEXT NOT NULL CHECK(json_valid(payload) AND length(CAST(payload AS BLOB))<=65536),
    payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(horizon_sequence,project_scope,kind,entity_id)
) STRICT;
CREATE TRIGGER state_retention_view_insert_only BEFORE INSERT ON state_retention_views
WHEN EXISTS(SELECT 1 FROM state_retention_views WHERE horizon_sequence=new.horizon_sequence
    AND project_scope=new.project_scope AND kind=new.kind AND entity_id=new.entity_id) OR
    new.horizon_sequence<=(SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1) OR
    NOT EXISTS(SELECT 1 FROM state_effects WHERE sequence=new.source_sequence AND sequence<=new.horizon_sequence
        AND outcome='accepted' AND project_scope=new.project_scope AND kind=new.kind AND
        entity_id=new.entity_id AND revision=new.revision) OR
    (SELECT count(*) FROM state_retention_views WHERE horizon_sequence=new.horizon_sequence)>=256 OR
    (SELECT COALESCE(sum(length(CAST(payload AS BLOB))),0) FROM state_retention_views WHERE horizon_sequence=new.horizon_sequence)+length(CAST(new.payload AS BLOB))>65536
BEGIN SELECT RAISE(ABORT,'state retention view binding or limit is unavailable'); END;
CREATE TRIGGER state_retention_view_immutable BEFORE UPDATE ON state_retention_views
BEGIN SELECT RAISE(ABORT,'state retention view is immutable'); END;
CREATE TRIGGER state_retention_view_required BEFORE DELETE ON state_retention_views
WHEN old.horizon_sequence=(SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1)
BEGIN SELECT RAISE(ABORT,'active state retention view is required'); END;
CREATE TRIGGER state_retention_horizon BEFORE UPDATE OF horizon_sequence ON state_checkpoint
WHEN new.horizon_sequence!=old.horizon_sequence AND (new.horizon_sequence<=old.horizon_sequence OR
    NOT EXISTS(SELECT 1 FROM state_retention_checkpoints c WHERE c.horizon_sequence=new.horizon_sequence
        AND c.view_count=(SELECT count(*) FROM state_retention_views WHERE horizon_sequence=c.horizon_sequence)
        AND c.content_bytes=(SELECT COALESCE(sum(length(CAST(payload AS BLOB))),0) FROM state_retention_views WHERE horizon_sequence=c.horizon_sequence)))
BEGIN SELECT RAISE(ABORT,'state retention horizon requires a complete checkpoint'); END;

-- State expiry records its actual checkpoint; no receipt alone authorizes history loss.
CREATE TRIGGER source_retention_state_horizon BEFORE INSERT ON source_retention_receipts
WHEN new.operation IN ('expire','delete') AND EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=new.evidence_id AND event_type='state.change/1') AND
    (new.state_horizon!=(SELECT horizon_sequence FROM state_checkpoint WHERE singleton=1) OR
    new.state_horizon<(SELECT rowid FROM intake_events WHERE receipt_id=new.evidence_id) OR
    NOT EXISTS(SELECT 1 FROM state_retention_checkpoints WHERE horizon_sequence=new.state_horizon))
BEGIN SELECT RAISE(ABORT,'state source retention requires a checkpoint'); END;

DROP TRIGGER intake_events_immutable;
CREATE TRIGGER intake_events_immutable BEFORE UPDATE ON intake_events
WHEN NOT (
    old.payload_state='original' AND new.payload_state='receipt' AND
    new.rowid=old.rowid AND new.receipt_id=old.receipt_id AND new.source_namespace=old.source_namespace AND
    new.event_id=old.event_id AND new.event_type=old.event_type AND
    new.fingerprint=old.fingerprint AND new.scopes=old.scopes AND
    new.occurred_at=old.occurred_at AND new.observed_at=old.observed_at AND
    new.correlation_id IS old.correlation_id AND new.causation_id IS old.causation_id AND
    NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=old.receipt_id AND delivered_at IS NULL) AND (
        (old.event_type='client.note/2' AND
        NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=old.receipt_id) AND
        NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=old.receipt_id) AND
        EXISTS(SELECT 1 FROM source_lifecycle_receipts r WHERE r.evidence_id=old.receipt_id AND r.operation='retain_receipt' AND
            new.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id))) OR
        EXISTS(SELECT 1 FROM source_retention_receipts r WHERE r.evidence_id=old.receipt_id AND r.operation='delete' AND
            new.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id) AND
            (old.event_type!='state.change/1' OR r.state_horizon>=old.rowid))
    )
)
BEGIN SELECT RAISE(ABORT,'admitted intake events require an authorized retention receipt'); END;
