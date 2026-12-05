-- TASK-096: immutable Evidence-only, explicitly declared resumable Episodes.
CREATE TABLE episodes (
    episode_id TEXT PRIMARY KEY NOT NULL CHECK(length(episode_id)=36),
    creator TEXT NOT NULL CHECK(length(creator) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    memberships TEXT NOT NULL CHECK(json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
    header TEXT NOT NULL CHECK(json_valid(header) AND json_type(header)='object' AND length(CAST(header AS BLOB))<=16384),
    recorded_at INTEGER NOT NULL,
    UNIQUE(creator,command_id)
) STRICT;
CREATE INDEX episodes_creator ON episodes(creator,episode_id);

CREATE TABLE episode_heads (
    episode_id TEXT PRIMARY KEY NOT NULL REFERENCES episodes(episode_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 257),
    entry_count INTEGER NOT NULL CHECK(entry_count BETWEEN 0 AND 256 AND revision=entry_count+1),
    source_count INTEGER NOT NULL CHECK(source_count BETWEEN 1 AND 128),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 1 AND 1048576),
    recorded_at INTEGER NOT NULL
) STRICT;
CREATE TABLE episode_commands (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    operation TEXT NOT NULL CHECK(operation IN ('create','append')),
    episode_id TEXT NOT NULL REFERENCES episodes(episode_id),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 257),
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 0 AND 256 AND revision=sequence+1),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(principal,command_id),
    UNIQUE(episode_id,sequence),
    CHECK((operation='create' AND sequence=0) OR (operation='append' AND sequence>0))
) STRICT;
CREATE TABLE episode_entries (
    episode_id TEXT NOT NULL REFERENCES episodes(episode_id),
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 256),
    entry_id TEXT NOT NULL CHECK(length(entry_id)=36),
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    entry TEXT NOT NULL CHECK(json_valid(entry) AND json_type(entry)='object' AND length(CAST(entry AS BLOB))<=16384 AND json_extract(entry,'$.entry_id')=entry_id),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(episode_id,sequence),
    UNIQUE(episode_id,entry_id),
    FOREIGN KEY(principal,command_id) REFERENCES episode_commands(principal,command_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE episode_sources (
    episode_id TEXT NOT NULL REFERENCES episodes(episode_id),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    version INTEGER NOT NULL CHECK(version=1),
    first_sequence INTEGER NOT NULL CHECK(first_sequence BETWEEN 0 AND 256),
    PRIMARY KEY(episode_id,evidence_id),
    CHECK(episode_id<>evidence_id)
) STRICT;
CREATE TABLE episode_entry_sources (
    episode_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    evidence_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version=1),
    PRIMARY KEY(episode_id,sequence,evidence_id),
    FOREIGN KEY(episode_id,sequence) REFERENCES episode_entries(episode_id,sequence),
    FOREIGN KEY(episode_id,evidence_id) REFERENCES episode_sources(episode_id,evidence_id)
) STRICT;

CREATE TRIGGER episode_entry_order BEFORE INSERT ON episode_entries BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM episode_heads WHERE episode_id=new.episode_id AND entry_count+1=new.sequence AND recorded_at<=new.recorded_at)
        THEN RAISE(ABORT,'episode append order differs') END;
END;
CREATE TRIGGER episode_command_binding BEFORE INSERT ON episode_commands BEGIN
    SELECT CASE WHEN new.operation='create' AND NOT EXISTS(SELECT 1 FROM episodes WHERE episode_id=new.episode_id AND creator=new.principal AND command_id=new.command_id AND recorded_at=new.recorded_at)
        OR new.operation='append' AND NOT EXISTS(SELECT 1 FROM episode_entries WHERE episode_id=new.episode_id AND sequence=new.sequence AND principal=new.principal AND command_id=new.command_id AND recorded_at=new.recorded_at)
        THEN RAISE(ABORT,'episode command binding differs') END;
END;
CREATE TRIGGER episode_entry_source_binding BEFORE INSERT ON episode_entry_sources BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM episode_entries e,json_each(e.entry,'$.sources') r WHERE e.episode_id=new.episode_id AND e.sequence=new.sequence AND json_extract(r.value,'$.evidence_id')=new.evidence_id AND json_extract(r.value,'$.version')=new.version)
        THEN RAISE(ABORT,'episode entry source binding differs') END;
END;
CREATE TRIGGER episode_head_insert_binding BEFORE INSERT ON episode_heads BEGIN
    SELECT CASE WHEN new.revision<>1 OR new.entry_count<>0
        OR new.payload_bytes<>(SELECT length(CAST(header AS BLOB)) FROM episodes WHERE episode_id=new.episode_id)
        OR new.recorded_at<>(SELECT recorded_at FROM episodes WHERE episode_id=new.episode_id)
        OR new.source_count<>(SELECT count(*) FROM episode_sources WHERE episode_id=new.episode_id AND first_sequence=0)
        OR new.source_count<>(SELECT json_array_length(header,'$.sources') FROM episodes WHERE episode_id=new.episode_id)
        THEN RAISE(ABORT,'episode initial head binding differs') END;
END;
CREATE TRIGGER episode_head_update_binding BEFORE UPDATE ON episode_heads BEGIN
    SELECT CASE WHEN new.episode_id<>old.episode_id OR new.revision<>old.revision+1 OR new.entry_count<>old.entry_count+1 OR new.recorded_at<old.recorded_at
        OR new.entry_count<>(SELECT count(*) FROM episode_entries WHERE episode_id=new.episode_id)
        OR new.source_count<>(SELECT count(*) FROM episode_sources WHERE episode_id=new.episode_id)
        OR new.payload_bytes<>(SELECT length(CAST(header AS BLOB)) FROM episodes WHERE episode_id=new.episode_id)+(SELECT coalesce(sum(length(CAST(entry AS BLOB))),0) FROM episode_entries WHERE episode_id=new.episode_id)
        OR new.recorded_at<>(SELECT recorded_at FROM episode_entries WHERE episode_id=new.episode_id AND sequence=new.entry_count)
        THEN RAISE(ABORT,'episode append head binding differs') END;
END;
CREATE TRIGGER episode_head_retained BEFORE DELETE ON episode_heads BEGIN SELECT RAISE(ABORT,'episode head is retained'); END;
CREATE TRIGGER episode_head_no_replace BEFORE INSERT ON episode_heads WHEN EXISTS(SELECT 1 FROM episode_heads WHERE episode_id=new.episode_id) BEGIN SELECT RAISE(ABORT,'episode head cannot be replaced'); END;
CREATE TRIGGER episode_head_insert_epoch AFTER INSERT ON episode_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
CREATE TRIGGER episode_head_update_epoch AFTER UPDATE ON episode_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
CREATE TRIGGER episode_complete_insert BEFORE INSERT ON episode_heads BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=new.episode_id AND (
EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.header,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.header,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=e.episode_id AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version') AND s.first_sequence=0))
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.conditions.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.creator AND c.command_id=e.command_id AND c.operation='create' AND c.sequence=0 AND c.revision=1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=new.episode_id AND (
EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.entry,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.entry,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.cause.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.outcome.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.principal AND c.command_id=e.command_id AND c.operation='append' AND c.sequence=e.sequence AND c.revision=e.sequence+1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=new.episode_id AND NOT (
(s.first_sequence=0 AND EXISTS(SELECT 1 FROM episodes e,json_each(e.header,'$.sources') r WHERE e.episode_id=s.episode_id AND json_extract(r.value,'$.evidence_id')=s.evidence_id AND json_extract(r.value,'$.version')=s.version))
OR (s.first_sequence>0 AND s.first_sequence=coalesce((SELECT min(sequence) FROM episode_entry_sources es WHERE es.episode_id=s.episode_id AND es.evidence_id=s.evidence_id AND es.version=s.version),-1))
))
 OR (SELECT count(*) FROM episode_commands WHERE episode_id=new.episode_id)<>new.entry_count+1
 THEN RAISE(ABORT,'episode source or receipt closure differs') END;
END;
CREATE TRIGGER episode_complete_update BEFORE UPDATE ON episode_heads BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=new.episode_id AND (
EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.header,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.header,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=e.episode_id AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version') AND s.first_sequence=0))
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.conditions.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.creator AND c.command_id=e.command_id AND c.operation='create' AND c.sequence=0 AND c.revision=1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=new.episode_id AND (
EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.entry,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.entry,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.cause.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.outcome.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.principal AND c.command_id=e.command_id AND c.operation='append' AND c.sequence=e.sequence AND c.revision=e.sequence+1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=new.episode_id AND NOT (
(s.first_sequence=0 AND EXISTS(SELECT 1 FROM episodes e,json_each(e.header,'$.sources') r WHERE e.episode_id=s.episode_id AND json_extract(r.value,'$.evidence_id')=s.evidence_id AND json_extract(r.value,'$.version')=s.version))
OR (s.first_sequence>0 AND s.first_sequence=coalesce((SELECT min(sequence) FROM episode_entry_sources es WHERE es.episode_id=s.episode_id AND es.evidence_id=s.evidence_id AND es.version=s.version),-1))
))
 OR (SELECT count(*) FROM episode_commands WHERE episode_id=new.episode_id)<>new.entry_count+1
 THEN RAISE(ABORT,'episode source or receipt closure differs') END;
END;
CREATE TRIGGER episodes_immutable BEFORE UPDATE ON episodes BEGIN SELECT RAISE(ABORT,'episode history is immutable'); END;
CREATE TRIGGER episodes_retained BEFORE DELETE ON episodes BEGIN SELECT RAISE(ABORT,'episode history requires an explicit retention policy'); END;
CREATE TRIGGER episodes_no_replace BEFORE INSERT ON episodes WHEN EXISTS(SELECT 1 FROM episodes WHERE episode_id=new.episode_id) BEGIN SELECT RAISE(ABORT,'episode history cannot be replaced'); END;
CREATE TRIGGER episode_entries_immutable BEFORE UPDATE ON episode_entries BEGIN SELECT RAISE(ABORT,'episode history is immutable'); END;
CREATE TRIGGER episode_entries_retained BEFORE DELETE ON episode_entries BEGIN SELECT RAISE(ABORT,'episode history requires an explicit retention policy'); END;
CREATE TRIGGER episode_entries_no_replace BEFORE INSERT ON episode_entries WHEN EXISTS(SELECT 1 FROM episode_entries WHERE episode_id=new.episode_id AND sequence=new.sequence) BEGIN SELECT RAISE(ABORT,'episode history cannot be replaced'); END;
CREATE TRIGGER episode_commands_immutable BEFORE UPDATE ON episode_commands BEGIN SELECT RAISE(ABORT,'episode history is immutable'); END;
CREATE TRIGGER episode_commands_retained BEFORE DELETE ON episode_commands BEGIN SELECT RAISE(ABORT,'episode history requires an explicit retention policy'); END;
CREATE TRIGGER episode_commands_no_replace BEFORE INSERT ON episode_commands WHEN EXISTS(SELECT 1 FROM episode_commands WHERE principal=new.principal AND command_id=new.command_id) BEGIN SELECT RAISE(ABORT,'episode history cannot be replaced'); END;
CREATE TRIGGER episode_sources_immutable BEFORE UPDATE ON episode_sources BEGIN SELECT RAISE(ABORT,'episode history is immutable'); END;
CREATE TRIGGER episode_sources_retained BEFORE DELETE ON episode_sources BEGIN SELECT RAISE(ABORT,'episode history requires an explicit retention policy'); END;
CREATE TRIGGER episode_sources_no_replace BEFORE INSERT ON episode_sources WHEN EXISTS(SELECT 1 FROM episode_sources WHERE episode_id=new.episode_id AND evidence_id=new.evidence_id) BEGIN SELECT RAISE(ABORT,'episode history cannot be replaced'); END;
CREATE TRIGGER episode_entry_sources_immutable BEFORE UPDATE ON episode_entry_sources BEGIN SELECT RAISE(ABORT,'episode history is immutable'); END;
CREATE TRIGGER episode_entry_sources_retained BEFORE DELETE ON episode_entry_sources BEGIN SELECT RAISE(ABORT,'episode history requires an explicit retention policy'); END;
CREATE TRIGGER episode_entry_sources_no_replace BEFORE INSERT ON episode_entry_sources WHEN EXISTS(SELECT 1 FROM episode_entry_sources WHERE episode_id=new.episode_id AND sequence=new.sequence AND evidence_id=new.evidence_id) BEGIN SELECT RAISE(ABORT,'episode history cannot be replaced'); END;
