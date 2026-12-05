-- State identity must be available before an unprocessed envelope is hydrated.
-- Retain only identity metadata; original bodies and authority/effect history
-- remain byte-for-byte intact. Go validates legacy originals and deletion
-- receipts before this forward migration publishes anything.
CREATE TABLE state_intake_identities (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES state_authority(receipt_id),
    sequence INTEGER NOT NULL UNIQUE CHECK(sequence>0),
    project_scope TEXT NOT NULL CHECK(substr(project_scope,1,8)='project:'
        AND length(substr(project_scope,9)) BETWEEN 1 AND 128
        AND substr(project_scope,9,1) GLOB '[A-Za-z0-9]'
        AND substr(project_scope,9) NOT GLOB '*[^A-Za-z0-9._-]*'),
    kind TEXT NOT NULL CHECK(kind IN ('project','task','execution','endpoint','hypothesis')),
    entity_id TEXT NOT NULL CHECK(length(entity_id) BETWEEN 1 AND 128
        AND entity_id NOT GLOB '*[^A-Za-z0-9._:-]*'),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 2147483647),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE INDEX state_intake_identity_key ON state_intake_identities(project_scope,kind,entity_id,sequence);

CREATE TRIGGER state_intake_identity_insert_only BEFORE INSERT ON state_intake_identities
WHEN EXISTS(SELECT 1 FROM state_intake_identities WHERE receipt_id=new.receipt_id OR sequence=new.sequence)
    OR NOT EXISTS(SELECT 1 FROM intake_events e
        JOIN state_authority a ON a.receipt_id=e.receipt_id
        JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state'
        LEFT JOIN state_effects f ON f.receipt_id=e.receipt_id
        WHERE e.receipt_id=new.receipt_id AND e.rowid=new.sequence AND o.sequence=e.rowid
            AND e.event_type='state.change/1' AND e.fingerprint=new.fingerprint
            AND a.fingerprint=e.fingerprint AND a.project_scope=new.project_scope
            AND a.admitted_at=e.observed_at AND a.admitted_at>0
            AND (f.receipt_id IS NULL OR (f.sequence=e.rowid AND f.project_scope=new.project_scope
                AND f.kind=new.kind AND f.entity_id=new.entity_id AND f.revision=new.revision AND f.fingerprint=e.fingerprint))
            AND ((e.payload_state='original' AND json_extract(e.envelope,'$.payload.kind') IS new.kind
                AND json_extract(e.envelope,'$.payload.entity_id') IS new.entity_id
                AND json_extract(e.envelope,'$.payload.revision') IS new.revision
                AND 'project:'||json_extract(e.envelope,'$.context_hints.project') IS new.project_scope)
            OR (e.payload_state='receipt' AND f.receipt_id IS NOT NULL
                AND NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=e.receipt_id AND delivered_at IS NULL)
                AND EXISTS(SELECT 1 FROM source_retention_receipts r
                    JOIN state_retention_checkpoints c ON c.horizon_sequence=r.state_horizon
                    WHERE r.evidence_id=e.receipt_id AND r.operation='delete' AND r.state_horizon>=e.rowid
                        AND e.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id)))))
BEGIN SELECT RAISE(ABORT,'State intake identity is unbound'); END;
CREATE TRIGGER state_intake_identity_immutable BEFORE UPDATE ON state_intake_identities
BEGIN SELECT RAISE(ABORT,'State intake identity is immutable'); END;
CREATE TRIGGER state_intake_identity_retained BEFORE DELETE ON state_intake_identities
BEGIN SELECT RAISE(ABORT,'State intake identity is retained'); END;

INSERT INTO state_intake_identities(receipt_id,sequence,project_scope,kind,entity_id,revision,fingerprint)
SELECT e.receipt_id,e.rowid,a.project_scope,
    CASE WHEN e.payload_state='original' THEN json_extract(e.envelope,'$.payload.kind') ELSE f.kind END,
    CASE WHEN e.payload_state='original' THEN json_extract(e.envelope,'$.payload.entity_id') ELSE f.entity_id END,
    CASE WHEN e.payload_state='original' THEN json_extract(e.envelope,'$.payload.revision') ELSE f.revision END,
    e.fingerprint
FROM intake_events e JOIN state_authority a ON a.receipt_id=e.receipt_id
LEFT JOIN state_effects f ON f.receipt_id=e.receipt_id WHERE e.event_type='state.change/1' ORDER BY e.rowid;

CREATE TRIGGER state_authority_insert_only BEFORE INSERT ON state_authority
WHEN EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=new.receipt_id)
BEGIN SELECT RAISE(ABORT,'State authority is immutable'); END;
CREATE TRIGGER state_authority_identity_publish AFTER INSERT ON state_authority BEGIN
    INSERT INTO state_intake_identities(receipt_id,sequence,project_scope,kind,entity_id,revision,fingerprint)
    SELECT new.receipt_id,e.rowid,new.project_scope,json_extract(e.envelope,'$.payload.kind'),
        json_extract(e.envelope,'$.payload.entity_id'),json_extract(e.envelope,'$.payload.revision'),new.fingerprint
    FROM intake_events e WHERE e.receipt_id=new.receipt_id;
END;

CREATE TRIGGER state_effect_intake_binding BEFORE INSERT ON state_effects
WHEN EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=new.receipt_id OR sequence=new.sequence)
    OR NOT EXISTS(SELECT 1 FROM state_intake_identities m WHERE m.receipt_id=new.receipt_id
        AND m.sequence=new.sequence AND m.project_scope=new.project_scope AND m.kind=new.kind
        AND m.entity_id=new.entity_id AND m.revision=new.revision AND m.fingerprint=new.fingerprint)
BEGIN SELECT RAISE(ABORT,'State effect is unbound'); END;
