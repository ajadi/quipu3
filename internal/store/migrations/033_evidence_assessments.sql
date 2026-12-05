-- TASK-103: owner-attested origin and bounded independence basis.
CREATE TABLE evidence_assessments (
    evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_records(evidence_id),
    evidence_version INTEGER NOT NULL CHECK(evidence_version=1),
    actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36 AND substr(command_id,9,1)='-' AND substr(command_id,14,1)='-' AND substr(command_id,19,1)='-' AND substr(command_id,24,1)='-' AND length(replace(command_id,'-',''))=32 AND lower(command_id) NOT GLOB '*[^0-9a-f-]*'),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('user_report','agent_inference','external_check')),
    evidence_metadata TEXT NOT NULL CHECK(length(CAST(evidence_metadata AS BLOB)) BETWEEN 1 AND 24576 AND json_valid(evidence_metadata) AND json_type(evidence_metadata)='object'),
    metadata_hash TEXT NOT NULL CHECK(length(metadata_hash)=64 AND metadata_hash NOT GLOB '*[^0-9a-f]*'),
    independent_of TEXT NOT NULL CHECK(length(CAST(independent_of AS BLOB)) BETWEEN 2 AND 2048 AND json_valid(independent_of) AND json_type(independent_of)='array' AND json_array_length(independent_of)<=16 AND (kind='external_check')=(json_array_length(independent_of)>0)),
    refs_hash TEXT NOT NULL CHECK(length(refs_hash)=64 AND refs_hash NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at BETWEEN -62135596799999999 AND 253402300799999999),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    UNIQUE(actor,command_id)
) STRICT;

CREATE TABLE evidence_assessment_basis (
    assessed_evidence_id TEXT NOT NULL REFERENCES evidence_assessments(evidence_id),
    root_evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    root_version INTEGER NOT NULL CHECK(root_version=1),
    PRIMARY KEY(assessed_evidence_id,root_evidence_id),
    CHECK(assessed_evidence_id<>root_evidence_id)
) STRICT;
CREATE INDEX evidence_assessment_basis_reverse ON evidence_assessment_basis(root_evidence_id,assessed_evidence_id);

CREATE TRIGGER evidence_assessments_complete BEFORE INSERT ON evidence_assessments BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM evidence_assessments WHERE evidence_id=new.evidence_id OR (actor=new.actor AND command_id=new.command_id))
        THEN RAISE(ABORT,'evidence assessment is immutable') END;
    SELECT CASE WHEN (SELECT count(*) FROM evidence_assessments WHERE actor=new.actor)>=1000 OR (SELECT count(*) FROM evidence_assessments)>=10000
        THEN RAISE(ABORT,'evidence assessment capacity is unavailable') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=new.evidence_id) OR
        EXISTS(SELECT 1 FROM json_each(new.independent_of) j WHERE json_extract(j.value,'$.evidence_id')=new.evidence_id OR
            EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=json_extract(j.value,'$.evidence_id')))
        THEN RAISE(ABORT,'retelling is not an assessment root') END;
    SELECT CASE WHEN (SELECT count(*) FROM json_each(new.evidence_metadata))<>11 OR
        EXISTS(SELECT 1 FROM json_each(new.evidence_metadata) GROUP BY key HAVING count(*)<>1) OR
        EXISTS(SELECT 1 FROM json_each(new.evidence_metadata) WHERE key NOT IN ('evidence_id','evidence_version','trusted_source','claimed_actor','statement_kind','memberships','occurred_at','observed_at','valid_at','privacy_class','retention_class')) OR
        EXISTS(SELECT 1 FROM json_each(new.evidence_metadata) WHERE (key IN ('evidence_version','occurred_at','observed_at') AND type<>'integer') OR (key='valid_at' AND type NOT IN ('integer','null')) OR
            (key IN ('evidence_id','trusted_source','claimed_actor','statement_kind','memberships','privacy_class','retention_class') AND type<>'text')) OR
        NOT EXISTS(SELECT 1 FROM evidence_records e JOIN intake_events i ON i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at
        WHERE e.evidence_id=new.evidence_id AND e.evidence_version=new.evidence_version
        AND e.evidence_id=json_extract(new.evidence_metadata,'$.evidence_id') AND e.evidence_version=json_extract(new.evidence_metadata,'$.evidence_version')
        AND e.trusted_source=json_extract(new.evidence_metadata,'$.trusted_source') AND e.claimed_actor=json_extract(new.evidence_metadata,'$.claimed_actor')
        AND e.statement_kind=json_extract(new.evidence_metadata,'$.statement_kind') AND e.memberships=json_extract(new.evidence_metadata,'$.memberships')
        AND e.occurred_at=json_extract(new.evidence_metadata,'$.occurred_at') AND e.observed_at=json_extract(new.evidence_metadata,'$.observed_at') AND e.valid_at IS json_extract(new.evidence_metadata,'$.valid_at')
        AND e.privacy_class=json_extract(new.evidence_metadata,'$.privacy_class') AND e.retention_class=json_extract(new.evidence_metadata,'$.retention_class')
        AND new.recorded_at>=e.observed_at AND length(CAST(e.memberships AS BLOB))<=16384 AND json_array_length(e.memberships) BETWEEN 1 AND 16 AND length(CAST(e.claimed_actor AS BLOB))<=2048)
        THEN RAISE(ABORT,'evidence assessment metadata differs') END;
    SELECT CASE WHEN new.evidence_metadata IS NOT (SELECT
        replace(replace(replace(replace(replace(json_object(
            'evidence_id',e.evidence_id,'evidence_version',e.evidence_version,'trusted_source',e.trusted_source,
            'claimed_actor',e.claimed_actor,'statement_kind',e.statement_kind,'memberships',e.memberships,
            'occurred_at',e.occurred_at,'observed_at',e.observed_at,'valid_at',e.valid_at,
            'privacy_class',e.privacy_class,'retention_class',e.retention_class),
            '&','\u0026'),'<','\u003c'),'>','\u003e'),char(8232),'\u2028'),char(8233),'\u2029')
        FROM evidence_records e WHERE e.evidence_id=new.evidence_id)
        THEN RAISE(ABORT,'evidence assessment metadata encoding differs') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM json_each(new.independent_of) j WHERE j.type<>'object' OR
        (SELECT count(*) FROM json_each(j.value))<>2 OR
        EXISTS(SELECT 1 FROM json_each(j.value) x WHERE x.key NOT IN ('evidence_id','evidence_version') OR (x.key='evidence_id' AND x.type<>'text') OR (x.key='evidence_version' AND x.type<>'integer')) OR
        json_extract(j.value,'$.evidence_version')<>1 OR NOT EXISTS(SELECT 1 FROM evidence_records e WHERE e.evidence_id=json_extract(j.value,'$.evidence_id') AND e.evidence_version=1)) OR
        (SELECT count(DISTINCT json_extract(value,'$.evidence_id')) FROM json_each(new.independent_of))<>json_array_length(new.independent_of) OR
        new.independent_of IS NOT (SELECT coalesce('['||group_concat(ref,',')||']','[]') FROM
            (SELECT json_object('evidence_id',json_extract(value,'$.evidence_id'),'evidence_version',1) ref FROM json_each(new.independent_of) ORDER BY json_extract(value,'$.evidence_id')))
        THEN RAISE(ABORT,'evidence assessment basis differs') END;
END;
CREATE TRIGGER evidence_assessments_roots AFTER INSERT ON evidence_assessments BEGIN
    INSERT INTO evidence_assessment_basis(assessed_evidence_id,root_evidence_id,root_version)
    SELECT new.evidence_id,json_extract(value,'$.evidence_id'),1 FROM json_each(new.independent_of);
END;
CREATE TRIGGER evidence_assessment_basis_complete BEFORE INSERT ON evidence_assessment_basis BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM evidence_assessment_basis WHERE assessed_evidence_id=new.assessed_evidence_id AND root_evidence_id=new.root_evidence_id) OR
        EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=new.root_evidence_id) OR
        NOT EXISTS(SELECT 1 FROM evidence_assessments a,json_each(a.independent_of) r WHERE a.evidence_id=new.assessed_evidence_id
            AND json_extract(r.value,'$.evidence_id')=new.root_evidence_id AND json_extract(r.value,'$.evidence_version')=new.root_version)
        THEN RAISE(ABORT,'evidence assessment witness differs') END;
END;
CREATE TRIGGER selection_events_assessment_roots BEFORE INSERT ON selection_events BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM evidence_assessments WHERE evidence_id=new.evidence_id) OR
        EXISTS(SELECT 1 FROM evidence_assessment_basis WHERE root_evidence_id=new.evidence_id)
        THEN RAISE(ABORT,'assessment root cannot become a retelling') END;
END;
CREATE TRIGGER evidence_assessments_immutable BEFORE UPDATE ON evidence_assessments BEGIN SELECT RAISE(ABORT,'evidence assessment is immutable'); END;
CREATE TRIGGER evidence_assessments_retained BEFORE DELETE ON evidence_assessments BEGIN SELECT RAISE(ABORT,'evidence assessment is retained'); END;
CREATE TRIGGER evidence_assessment_basis_immutable BEFORE UPDATE ON evidence_assessment_basis BEGIN SELECT RAISE(ABORT,'evidence assessment basis is immutable'); END;
CREATE TRIGGER evidence_assessment_basis_retained BEFORE DELETE ON evidence_assessment_basis BEGIN SELECT RAISE(ABORT,'evidence assessment basis is retained'); END;
