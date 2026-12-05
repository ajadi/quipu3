-- TASK-079: General Event Intake. Activity events are separate from atom
-- lifecycle events and never create atoms. An admitted event and its delivery
-- rows commit together; admitted envelopes are immutable, and delivery rows
-- change only through their lease/acknowledgement bookkeeping.
CREATE TABLE intake_events (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK(length(receipt_id)=36),
    source_namespace TEXT NOT NULL CHECK(length(source_namespace) BETWEEN 3 AND 128),
    event_id TEXT NOT NULL CHECK(length(event_id) BETWEEN 1 AND 128),
    event_type TEXT NOT NULL CHECK(length(event_type) BETWEEN 3 AND 64),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    envelope TEXT NOT NULL CHECK(json_valid(envelope) AND length(CAST(envelope AS BLOB)) BETWEEN 2 AND 65536),
    scopes TEXT NOT NULL CHECK(json_valid(scopes) AND json_type(scopes)='array'),
    occurred_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    correlation_id TEXT CHECK(correlation_id IS NULL OR length(correlation_id) BETWEEN 1 AND 128),
    causation_id TEXT CHECK(causation_id IS NULL OR length(causation_id) BETWEEN 1 AND 128),
    UNIQUE(source_namespace,event_id)
) STRICT;
CREATE TRIGGER intake_events_immutable BEFORE UPDATE ON intake_events BEGIN
    SELECT RAISE(ABORT,'admitted intake events are immutable');
END;
-- INSERT OR REPLACE would delete a conflicting row without its DELETE trigger.
CREATE TRIGGER intake_events_insert_only BEFORE INSERT ON intake_events
WHEN EXISTS (SELECT 1 FROM intake_events WHERE receipt_id=new.receipt_id OR (source_namespace=new.source_namespace AND event_id=new.event_id)) BEGIN
    SELECT RAISE(ABORT,'admitted intake events are immutable');
END;
CREATE TRIGGER intake_events_required BEFORE DELETE ON intake_events BEGIN
    SELECT RAISE(ABORT,'admitted intake events require an explicit retention policy');
END;
-- sequence is the admission order of the event (its intake_events rowid).
CREATE TABLE intake_outbox (
    receipt_id TEXT NOT NULL REFERENCES intake_events(receipt_id),
    consumer TEXT NOT NULL CHECK(consumer IN ('memory_policy','state')),
    sequence INTEGER NOT NULL CHECK(sequence>0),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    leased_until INTEGER,
    delivered_at INTEGER,
    PRIMARY KEY(receipt_id,consumer)
) STRICT;
CREATE INDEX intake_outbox_pending ON intake_outbox(consumer,delivered_at,sequence);
CREATE TRIGGER intake_outbox_insert_only BEFORE INSERT ON intake_outbox
WHEN EXISTS (SELECT 1 FROM intake_outbox WHERE receipt_id=new.receipt_id AND consumer=new.consumer)
    OR new.sequence IS NOT (SELECT rowid FROM intake_events WHERE receipt_id=new.receipt_id) BEGIN
    SELECT RAISE(ABORT,'intake outbox identity is immutable');
END;
CREATE TRIGGER intake_outbox_final BEFORE UPDATE ON intake_outbox WHEN old.delivered_at IS NOT NULL BEGIN
    SELECT RAISE(ABORT,'delivered intake outbox entries are final');
END;
CREATE TRIGGER intake_outbox_identity BEFORE UPDATE OF receipt_id,consumer,sequence ON intake_outbox BEGIN
    SELECT RAISE(ABORT,'intake outbox identity is immutable');
END;
CREATE TRIGGER intake_outbox_required BEFORE DELETE ON intake_outbox BEGIN
    SELECT RAISE(ABORT,'intake outbox entries require an explicit retention policy');
END;

-- Cutover may now read schema-v10 sources, so an origin may record version 10
-- or later. Rebuild the origin table with the same columns and rowids; its
-- children reference it through deferred keys, which the re-inserted parents
-- satisfy again before this transaction commits. No evidence row changes.
CREATE TABLE cutover_origins_v9 (
    origin_id TEXT NOT NULL,
    inventory_format INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    core_id TEXT,
    fingerprint TEXT NOT NULL,
    history_run_id TEXT
) STRICT;
INSERT INTO cutover_origins_v9(rowid,origin_id,inventory_format,schema_version,core_id,fingerprint,history_run_id)
    SELECT rowid,origin_id,inventory_format,schema_version,core_id,fingerprint,history_run_id FROM cutover_origins;
DROP TABLE cutover_origins;
CREATE TABLE cutover_origins (
    origin_id TEXT NOT NULL CHECK(length(origin_id)=64 AND origin_id NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    inventory_format INTEGER NOT NULL CHECK(inventory_format IN (2,3)),
    schema_version INTEGER NOT NULL CHECK(schema_version>=4),
    core_id TEXT CHECK(core_id IS NULL OR length(core_id)=36),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    history_run_id TEXT REFERENCES cutover_runs(run_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((schema_version<6 AND core_id IS NULL) OR (schema_version>=6 AND core_id IS NOT NULL)),
    CHECK(history_run_id IS NULL OR schema_version>=9)
) STRICT;
INSERT INTO cutover_origins(rowid,origin_id,inventory_format,schema_version,core_id,fingerprint,history_run_id)
    SELECT rowid,origin_id,inventory_format,schema_version,core_id,fingerprint,history_run_id FROM cutover_origins_v9;
DROP TABLE cutover_origins_v9;
CREATE TRIGGER cutover_origins_immutable BEFORE UPDATE ON cutover_origins BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_origins_required BEFORE DELETE ON cutover_origins BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;
