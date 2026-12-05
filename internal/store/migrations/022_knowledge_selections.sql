-- TASK-103: one immutable, complete metadata selection; no delivered/verified claim.
CREATE TABLE knowledge_selections (
    output_id TEXT PRIMARY KEY NOT NULL CHECK(length(output_id)=36 AND substr(output_id,9,1)='-' AND substr(output_id,14,1)='-' AND substr(output_id,19,1)='-' AND substr(output_id,24,1)='-' AND length(replace(output_id,'-',''))=32 AND lower(output_id) NOT GLOB '*[^0-9a-f-]*'),
    actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36 AND substr(command_id,9,1)='-' AND substr(command_id,14,1)='-' AND substr(command_id,19,1)='-' AND substr(command_id,24,1)='-' AND length(replace(command_id,'-',''))=32 AND lower(command_id) NOT GLOB '*[^0-9a-f-]*'),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    knowledge_status TEXT NOT NULL CHECK(knowledge_status IN ('proposed','accepted')),
    body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
    sources_hash TEXT NOT NULL CHECK(length(sources_hash)=64 AND sources_hash NOT GLOB '*[^0-9a-f]*'),
    memberships TEXT NOT NULL CHECK(length(CAST(memberships AS BLOB)) BETWEEN 1 AND 16384 AND json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
    memberships_hash TEXT NOT NULL CHECK(length(memberships_hash)=64 AND memberships_hash NOT GLOB '*[^0-9a-f]*'),
    source_refs TEXT NOT NULL CHECK(length(CAST(source_refs AS BLOB)) BETWEEN 1 AND 8192 AND json_valid(source_refs) AND json_type(source_refs)='array' AND json_array_length(source_refs) BETWEEN 1 AND 16),
    refs_hash TEXT NOT NULL CHECK(length(refs_hash)=64 AND refs_hash NOT GLOB '*[^0-9a-f]*'),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    consumer_claim TEXT NOT NULL CHECK(length(CAST(consumer_claim AS BLOB))<=128 AND instr(CAST(consumer_claim AS BLOB),x'00')=0 AND consumer_claim NOT GLOB '*[^a-zA-Z0-9._:-]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at BETWEEN -62135596800000000 AND 253402300799999999),
    UNIQUE(actor,command_id),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision),
    CHECK(output_id<>knowledge_id)
) STRICT;

CREATE TRIGGER selection_complete BEFORE INSERT ON knowledge_selections BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.output_id OR (actor=new.actor AND command_id=new.command_id))
        THEN RAISE(ABORT,'selection cannot be replaced') END;
    SELECT CASE WHEN (SELECT count(*) FROM knowledge_selections WHERE actor=new.actor)>=1000 OR (SELECT count(*) FROM knowledge_selections)>=10000
        THEN RAISE(ABORT,'selection capacity is unavailable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_records r JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id
        JOIN knowledge_versions v ON v.knowledge_id=h.knowledge_id AND v.revision=h.revision
        WHERE r.knowledge_id=new.knowledge_id AND h.revision=new.revision AND v.status=new.knowledge_status
        AND v.body_hash=new.body_hash AND v.sources_hash=new.sources_hash AND r.memberships=new.memberships
        AND r.memberships_hash=new.memberships_hash AND v.recorded_at<=new.recorded_at
        AND r.source_count=json_array_length(new.source_refs)
        AND r.source_count=(SELECT count(*) FROM knowledge_sources WHERE knowledge_id=r.knowledge_id AND revision=v.revision)
        AND r.source_count=(SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=r.knowledge_id))
        OR EXISTS(SELECT 1 FROM knowledge_source_identities f WHERE f.knowledge_id=new.knowledge_id AND NOT EXISTS(
            SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=f.knowledge_id AND s.revision=new.revision AND s.assertion_id=f.assertion_id AND f.founding_evidence_id=f.assertion_id))
        OR EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=new.knowledge_id AND s.revision=new.revision AND (
            NOT EXISTS(SELECT 1 FROM knowledge_source_identities f WHERE f.knowledge_id=s.knowledge_id AND f.assertion_id=s.assertion_id)
            OR NOT EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
                JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE a.assertion_id=s.assertion_id AND a.current_version=s.assertion_version AND v.evidence_id=s.evidence_id)))
        THEN RAISE(ABORT,'selection exact basis is unavailable') END;
    -- Exact ordered reconstruction binds both directions, every key/type and all roots.
    -- UUIDs/roles are ASCII, so this encoding equals the Go canonical reference array.
    SELECT CASE WHEN new.source_refs IS NOT (SELECT json_group_array(json_object(
        'assertion_id',s.assertion_id,'assertion_version',s.assertion_version,'role',s.role,
        'evidence_id',s.evidence_id,'evidence_version',1)) FROM
        (SELECT assertion_id,assertion_version,role,evidence_id FROM knowledge_sources
         WHERE knowledge_id=new.knowledge_id AND revision=new.revision ORDER BY assertion_id) s)
        THEN RAISE(ABORT,'selection source closure differs') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM atoms WHERE id=new.output_id UNION ALL SELECT 1 FROM evidence_records WHERE evidence_id=new.output_id
        UNION ALL SELECT 1 FROM assertions WHERE assertion_id=new.output_id UNION ALL SELECT 1 FROM episodes WHERE episode_id=new.output_id
        UNION ALL SELECT 1 FROM temporal_assertions WHERE timeline_id=new.output_id UNION ALL SELECT 1 FROM knowledge_records WHERE knowledge_id=new.output_id)
        THEN RAISE(ABORT,'selection identity is unavailable') END;
END;
CREATE TRIGGER selection_immutable BEFORE UPDATE ON knowledge_selections BEGIN SELECT RAISE(ABORT,'selection is immutable'); END;
CREATE TRIGGER selection_retained BEFORE DELETE ON knowledge_selections BEGIN SELECT RAISE(ABORT,'selection requires retention'); END;
CREATE TRIGGER atoms_no_selection_shadow BEFORE INSERT ON atoms WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
CREATE TRIGGER evidence_no_selection_shadow BEFORE INSERT ON evidence_records WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.evidence_id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
CREATE TRIGGER assertions_no_selection_shadow BEFORE INSERT ON assertions WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.assertion_id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
CREATE TRIGGER episodes_no_selection_shadow BEFORE INSERT ON episodes WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.episode_id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
CREATE TRIGGER temporal_no_selection_shadow BEFORE INSERT ON temporal_assertions WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.timeline_id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
CREATE TRIGGER knowledge_no_selection_shadow BEFORE INSERT ON knowledge_records WHEN EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=new.knowledge_id) BEGIN SELECT RAISE(ABORT,'selection identity cannot be shadowed'); END;
