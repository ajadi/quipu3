-- TASK-103: bounded immutable retelling association; never verified support.
CREATE TABLE selection_events (
    evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_records(evidence_id),
    evidence_version INTEGER NOT NULL CHECK(evidence_version=1),
    actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36 AND substr(command_id,9,1)='-' AND substr(command_id,14,1)='-' AND substr(command_id,19,1)='-' AND substr(command_id,24,1)='-' AND length(replace(command_id,'-',''))=32 AND lower(command_id) NOT GLOB '*[^0-9a-f-]*'),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    output_id TEXT NOT NULL REFERENCES knowledge_selections(output_id),
    selection_binding_hash TEXT NOT NULL CHECK(length(selection_binding_hash)=64 AND selection_binding_hash NOT GLOB '*[^0-9a-f]*'),
    event_metadata TEXT NOT NULL CHECK(length(CAST(event_metadata AS BLOB)) BETWEEN 1 AND 24576 AND json_valid(event_metadata) AND json_type(event_metadata)='object'),
    event_metadata_hash TEXT NOT NULL CHECK(length(event_metadata_hash)=64 AND event_metadata_hash NOT GLOB '*[^0-9a-f]*'),
    source_refs TEXT NOT NULL CHECK(length(CAST(source_refs AS BLOB)) BETWEEN 1 AND 8192 AND json_valid(source_refs) AND json_type(source_refs)='array' AND json_array_length(source_refs) BETWEEN 1 AND 16),
    refs_hash TEXT NOT NULL CHECK(length(refs_hash)=64 AND refs_hash NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at BETWEEN -62135596799999999 AND 253402300799999999),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    UNIQUE(actor,command_id),
    CHECK(evidence_id<>output_id)
) STRICT;
CREATE INDEX selection_events_output ON selection_events(output_id,evidence_id);

CREATE TABLE selection_event_roots (
    event_evidence_id TEXT NOT NULL REFERENCES selection_events(evidence_id),
    root_evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    root_version INTEGER NOT NULL CHECK(root_version=1),
    PRIMARY KEY(event_evidence_id,root_evidence_id),
    CHECK(event_evidence_id<>root_evidence_id)
) STRICT;
CREATE INDEX selection_event_roots_reverse ON selection_event_roots(root_evidence_id,event_evidence_id);

CREATE TRIGGER selection_events_complete BEFORE INSERT ON selection_events BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=new.evidence_id OR (actor=new.actor AND command_id=new.command_id))
        THEN RAISE(ABORT,'event association is immutable') END;
    SELECT CASE WHEN (SELECT count(*) FROM selection_events WHERE actor=new.actor)>=1000 OR (SELECT count(*) FROM selection_events)>=10000
        THEN RAISE(ABORT,'event association capacity is unavailable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_selections s WHERE s.output_id=new.output_id AND s.binding_hash=new.selection_binding_hash
        AND s.source_refs=new.source_refs AND s.refs_hash=new.refs_hash AND s.recorded_at<=json_extract(new.event_metadata,'$.observed_at'))
        THEN RAISE(ABORT,'event association selection binding differs') END;
    SELECT CASE WHEN (SELECT count(*) FROM json_each(new.event_metadata))<>11 OR
        EXISTS(SELECT 1 FROM json_each(new.event_metadata) GROUP BY key HAVING count(*)<>1) OR
        EXISTS(SELECT 1 FROM json_each(new.event_metadata) WHERE key NOT IN ('evidence_id','evidence_version','trusted_source','claimed_actor','statement_kind','memberships','occurred_at','observed_at','valid_at','privacy_class','retention_class')) OR
        EXISTS(SELECT 1 FROM json_each(new.event_metadata) WHERE (key IN ('evidence_version','occurred_at','observed_at') AND type<>'integer') OR (key='valid_at' AND type NOT IN ('integer','null')) OR
            (key IN ('evidence_id','trusted_source','claimed_actor','statement_kind','memberships','privacy_class','retention_class') AND type<>'text')) OR
        NOT EXISTS(SELECT 1 FROM evidence_records e JOIN intake_events i ON i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at
        WHERE e.evidence_id=new.evidence_id AND e.evidence_version=new.evidence_version
        AND e.evidence_id=json_extract(new.event_metadata,'$.evidence_id') AND e.evidence_version=json_extract(new.event_metadata,'$.evidence_version')
        AND e.trusted_source=json_extract(new.event_metadata,'$.trusted_source') AND e.claimed_actor=json_extract(new.event_metadata,'$.claimed_actor')
        AND e.statement_kind=json_extract(new.event_metadata,'$.statement_kind') AND e.memberships=json_extract(new.event_metadata,'$.memberships')
        AND e.occurred_at=json_extract(new.event_metadata,'$.occurred_at') AND e.observed_at=json_extract(new.event_metadata,'$.observed_at') AND e.valid_at IS json_extract(new.event_metadata,'$.valid_at')
        AND e.privacy_class=json_extract(new.event_metadata,'$.privacy_class') AND e.retention_class=json_extract(new.event_metadata,'$.retention_class')
        AND new.recorded_at>=e.observed_at AND length(CAST(e.memberships AS BLOB))<=16384 AND json_array_length(e.memberships) BETWEEN 1 AND 16 AND length(CAST(e.claimed_actor AS BLOB))<=2048)
        THEN RAISE(ABORT,'event association metadata differs') END;
    -- Match encoding/json's fixed field order and HTML/U+2028/U+2029 escaping.
    -- claimed_actor and memberships remain strings containing their exact bytes.
    SELECT CASE WHEN new.event_metadata IS NOT (SELECT
        replace(replace(replace(replace(replace(json_object(
            'evidence_id',e.evidence_id,'evidence_version',e.evidence_version,'trusted_source',e.trusted_source,
            'claimed_actor',e.claimed_actor,'statement_kind',e.statement_kind,'memberships',e.memberships,
            'occurred_at',e.occurred_at,'observed_at',e.observed_at,'valid_at',e.valid_at,
            'privacy_class',e.privacy_class,'retention_class',e.retention_class),
            '&','\u0026'),'<','\u003c'),'>','\u003e'),char(8232),'\u2028'),char(8233),'\u2029')
        FROM evidence_records e WHERE e.evidence_id=new.evidence_id)
        THEN RAISE(ABORT,'event association metadata encoding differs') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM selection_event_roots WHERE root_evidence_id=new.evidence_id) OR
        EXISTS(SELECT 1 FROM json_each(new.source_refs) j WHERE json_extract(j.value,'$.evidence_id')=new.evidence_id OR
            EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=json_extract(j.value,'$.evidence_id')))
        THEN RAISE(ABORT,'recursive event association is unavailable') END;
END;
CREATE TRIGGER selection_events_roots AFTER INSERT ON selection_events BEGIN
    INSERT INTO selection_event_roots(event_evidence_id,root_evidence_id,root_version)
    SELECT DISTINCT new.evidence_id,json_extract(value,'$.evidence_id'),json_extract(value,'$.evidence_version') FROM json_each(new.source_refs);
END;
CREATE TRIGGER selection_event_roots_complete BEFORE INSERT ON selection_event_roots BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM selection_event_roots WHERE event_evidence_id=new.event_evidence_id AND root_evidence_id=new.root_evidence_id) OR
        EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=new.root_evidence_id) OR
        NOT EXISTS(SELECT 1 FROM selection_events e,json_each(e.source_refs) r WHERE e.evidence_id=new.event_evidence_id
            AND json_extract(r.value,'$.evidence_id')=new.root_evidence_id AND json_extract(r.value,'$.evidence_version')=new.root_version)
        THEN RAISE(ABORT,'event association root differs') END;
END;
CREATE TRIGGER selection_events_immutable BEFORE UPDATE ON selection_events BEGIN SELECT RAISE(ABORT,'event association is immutable'); END;
CREATE TRIGGER selection_events_retained BEFORE DELETE ON selection_events BEGIN SELECT RAISE(ABORT,'event association is retained'); END;
CREATE TRIGGER selection_event_roots_immutable BEFORE UPDATE ON selection_event_roots BEGIN SELECT RAISE(ABORT,'event association roots are immutable'); END;
CREATE TRIGGER selection_event_roots_retained BEFORE DELETE ON selection_event_roots BEGIN SELECT RAISE(ABORT,'event association roots are retained'); END;
