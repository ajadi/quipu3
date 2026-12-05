-- TASK-083: separate, fixed-source, explicit-proposal Knowledge v1.
CREATE TABLE knowledge_records (
    knowledge_id TEXT PRIMARY KEY NOT NULL CHECK(length(knowledge_id)=36),
    creator TEXT NOT NULL CHECK(length(creator) BETWEEN 1 AND 256),
    memberships TEXT NOT NULL CHECK(json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
    memberships_hash TEXT NOT NULL CHECK(length(memberships_hash)=64 AND memberships_hash NOT GLOB '*[^0-9a-f]*'),
    source_count INTEGER NOT NULL CHECK(source_count BETWEEN 1 AND 16),
    recorded_at INTEGER NOT NULL
) STRICT;
CREATE INDEX knowledge_records_creator ON knowledge_records(creator,knowledge_id);
CREATE TABLE knowledge_source_identities (
    knowledge_id TEXT NOT NULL REFERENCES knowledge_records(knowledge_id),
    assertion_id TEXT NOT NULL REFERENCES assertions(assertion_id),
    founding_evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    PRIMARY KEY(knowledge_id,assertion_id),
    CHECK(assertion_id=founding_evidence_id AND knowledge_id<>assertion_id)
) STRICT;
CREATE TABLE knowledge_versions (
    knowledge_id TEXT NOT NULL REFERENCES knowledge_records(knowledge_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    parent_revision INTEGER NOT NULL CHECK(parent_revision=revision-1),
    derivation_revision INTEGER NOT NULL CHECK(derivation_revision BETWEEN 1 AND revision),
    operation TEXT NOT NULL CHECK(operation IN ('derive','accept')),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    status TEXT NOT NULL CHECK(status IN ('proposed','accepted')),
    body TEXT NOT NULL CHECK(json_valid(body) AND json_type(body)='object' AND length(CAST(body AS BLOB)) BETWEEN 1 AND 32768),
    body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
    sources_hash TEXT NOT NULL CHECK(length(sources_hash)=64 AND sources_hash NOT GLOB '*[^0-9a-f]*'),
    accepted_by TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(knowledge_id,revision),
    UNIQUE(principal,command_id),
    CHECK((operation='derive' AND status='proposed' AND accepted_by='' AND derivation_revision=revision)
       OR (operation='accept' AND status='accepted' AND accepted_by=principal AND parent_revision>0 AND derivation_revision<revision)),
    FOREIGN KEY(principal,command_id) REFERENCES knowledge_commands(principal,command_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE knowledge_sources (
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    assertion_id TEXT NOT NULL,
    assertion_version INTEGER NOT NULL CHECK(assertion_version BETWEEN 1 AND 1024),
    role TEXT NOT NULL CHECK(role IN ('substantive','reference_only','unknown')),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    PRIMARY KEY(knowledge_id,revision,assertion_id),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision),
    FOREIGN KEY(knowledge_id,assertion_id) REFERENCES knowledge_source_identities(knowledge_id,assertion_id),
    FOREIGN KEY(assertion_id,assertion_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE TABLE knowledge_commands (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    operation TEXT NOT NULL CHECK(operation IN ('derive','accept')),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    request TEXT NOT NULL CHECK(json_valid(request) AND json_type(request)='object' AND length(CAST(request AS BLOB)) BETWEEN 1 AND 65536),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(principal,command_id),
    UNIQUE(knowledge_id,revision),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE TABLE knowledge_heads (
    knowledge_id TEXT PRIMARY KEY NOT NULL REFERENCES knowledge_records(knowledge_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 1 AND 1048576),
    recorded_at INTEGER NOT NULL,
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;

CREATE TRIGGER knowledge_identity_collision BEFORE INSERT ON knowledge_records BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM atoms WHERE id=new.knowledge_id UNION ALL SELECT 1 FROM evidence_records WHERE evidence_id=new.knowledge_id UNION ALL SELECT 1 FROM assertions WHERE assertion_id=new.knowledge_id UNION ALL SELECT 1 FROM episodes WHERE episode_id=new.knowledge_id UNION ALL SELECT 1 FROM temporal_assertions WHERE timeline_id=new.knowledge_id)
        THEN RAISE(ABORT,'Knowledge identity collides with another record') END;
END;
CREATE TRIGGER knowledge_fixed_sources BEFORE INSERT ON knowledge_source_identities
WHEN EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id) BEGIN
    SELECT RAISE(ABORT,'Knowledge source identity set is sealed');
END;
CREATE TRIGGER atoms_no_knowledge_shadow BEFORE INSERT ON atoms WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.id) BEGIN SELECT RAISE(ABORT,'Knowledge identity cannot be shadowed'); END;
CREATE TRIGGER evidence_no_knowledge_shadow BEFORE INSERT ON evidence_records WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.evidence_id) BEGIN SELECT RAISE(ABORT,'Knowledge identity cannot be shadowed'); END;
CREATE TRIGGER assertions_no_knowledge_shadow BEFORE INSERT ON assertions WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.assertion_id) BEGIN SELECT RAISE(ABORT,'Knowledge identity cannot be shadowed'); END;
CREATE TRIGGER episodes_no_knowledge_shadow BEFORE INSERT ON episodes WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.episode_id) BEGIN SELECT RAISE(ABORT,'Knowledge identity cannot be shadowed'); END;
CREATE TRIGGER temporal_no_knowledge_shadow BEFORE INSERT ON temporal_assertions WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.timeline_id) BEGIN SELECT RAISE(ABORT,'Knowledge identity cannot be shadowed'); END;

CREATE TRIGGER knowledge_version_order BEFORE INSERT ON knowledge_versions BEGIN
    SELECT CASE WHEN new.revision=1 AND (new.operation<>'derive' OR EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id))
        OR new.revision>1 AND NOT EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id AND revision=new.parent_revision AND recorded_at<=new.recorded_at)
        OR new.operation='accept' AND NOT EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=new.knowledge_id AND p.revision=new.parent_revision AND p.status='proposed' AND p.body=new.body AND p.body_hash=new.body_hash AND p.sources_hash=new.sources_hash AND p.derivation_revision=new.derivation_revision)
        THEN RAISE(ABORT,'Knowledge revision basis differs') END;
END;
CREATE TRIGGER knowledge_source_binding BEFORE INSERT ON knowledge_sources BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id WHERE v.assertion_id=new.assertion_id AND v.version=new.assertion_version AND v.evidence_id=new.evidence_id AND a.current_version=new.assertion_version)
        OR NOT EXISTS(SELECT 1 FROM knowledge_versions k,json_each(k.body,'$.sources') r WHERE k.knowledge_id=new.knowledge_id AND k.revision=new.revision AND json_extract(r.value,'$.assertion_id')=new.assertion_id AND json_extract(r.value,'$.version')=new.assertion_version AND json_extract(r.value,'$.role')=new.role)
        THEN RAISE(ABORT,'Knowledge exact source differs') END;
END;
CREATE TRIGGER knowledge_command_binding BEFORE INSERT ON knowledge_commands BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=new.knowledge_id AND v.revision=new.revision AND v.principal=new.principal AND v.command_id=new.command_id AND v.operation=new.operation AND v.recorded_at=new.recorded_at)
        OR json_extract(new.request,'$.principal') IS NOT new.principal OR json_extract(new.request,'$.operation') IS NOT new.operation
        OR json_extract(new.request,'$.request.knowledge_id') IS NOT new.knowledge_id
        OR json_extract(new.request,'$.request.command_id') IS NOT new.command_id
        OR json_extract(new.request,'$.request.expected_revision') IS NOT new.revision-1
        OR json_extract(new.request,'$.request.version') IS NOT 1
        OR new.operation='derive' AND json_extract(new.request,'$.request.body') IS NOT (SELECT body FROM knowledge_versions WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'Knowledge command binding differs') END;
END;
CREATE TRIGGER knowledge_complete_insert BEFORE INSERT ON knowledge_heads BEGIN
    SELECT CASE WHEN new.revision<>1 OR new.payload_bytes IS NOT (SELECT length(CAST(body AS BLOB)) FROM knowledge_versions WHERE knowledge_id=new.knowledge_id AND revision=1)
        OR new.recorded_at IS NOT (SELECT recorded_at FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
        THEN RAISE(ABORT,'Knowledge initial head differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision WHERE v.knowledge_id=new.knowledge_id AND v.revision=new.revision AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at AND v.recorded_at=new.recorded_at)
    OR (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=new.knowledge_id) IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    OR (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=new.knowledge_id AND revision=new.revision) IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    OR EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=new.knowledge_id AND v.revision=new.revision AND (
      EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
      OR EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
      OR coalesce(json_type(v.body,'$.sources'),'')<>'array'
      OR json_array_length(v.body,'$.sources') IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
      OR EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
      OR EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
      OR v.operation='accept' AND EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=s.knowledge_id AND p.revision=v.parent_revision AND p.assertion_id=s.assertion_id AND p.assertion_version=s.assertion_version AND p.role=s.role AND p.evidence_id=s.evidence_id))
    ))
    OR EXISTS(SELECT 1 FROM knowledge_commands c WHERE c.knowledge_id=new.knowledge_id AND c.revision=new.revision AND (
      EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
      OR EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
      OR c.operation='derive' AND json_extract(c.request,'$.request.memberships') IS NOT (SELECT memberships FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    ))
    THEN RAISE(ABORT,'Knowledge source or command closure differs') END;
END;
CREATE TRIGGER knowledge_complete_update BEFORE UPDATE ON knowledge_heads BEGIN
    SELECT CASE WHEN new.knowledge_id<>old.knowledge_id OR new.revision<>old.revision+1 OR new.recorded_at<old.recorded_at
        OR new.payload_bytes IS NOT old.payload_bytes+(SELECT length(CAST(body AS BLOB)) FROM knowledge_versions WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'Knowledge next head differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision WHERE v.knowledge_id=new.knowledge_id AND v.revision=new.revision AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at AND v.recorded_at=new.recorded_at)
    OR (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=new.knowledge_id) IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    OR (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=new.knowledge_id AND revision=new.revision) IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    OR EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=new.knowledge_id AND v.revision=new.revision AND (
      EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
      OR EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
      OR coalesce(json_type(v.body,'$.sources'),'')<>'array'
      OR json_array_length(v.body,'$.sources') IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
      OR EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
      OR EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
      OR v.operation='accept' AND EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=s.knowledge_id AND p.revision=v.parent_revision AND p.assertion_id=s.assertion_id AND p.assertion_version=s.assertion_version AND p.role=s.role AND p.evidence_id=s.evidence_id))
    ))
    OR EXISTS(SELECT 1 FROM knowledge_commands c WHERE c.knowledge_id=new.knowledge_id AND c.revision=new.revision AND (
      EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
      OR EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
      OR c.operation='derive' AND json_extract(c.request,'$.request.memberships') IS NOT (SELECT memberships FROM knowledge_records WHERE knowledge_id=new.knowledge_id)
    ))
    THEN RAISE(ABORT,'Knowledge source or command closure differs') END;
END;
CREATE TRIGGER knowledge_epoch_insert AFTER INSERT ON knowledge_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
CREATE TRIGGER knowledge_epoch_update AFTER UPDATE ON knowledge_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
CREATE TRIGGER knowledge_heads_retained BEFORE DELETE ON knowledge_heads BEGIN SELECT RAISE(ABORT,'Knowledge head requires explicit retention'); END;
CREATE TRIGGER knowledge_heads_no_replace BEFORE INSERT ON knowledge_heads WHEN EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id) BEGIN SELECT RAISE(ABORT,'Knowledge head cannot be replaced'); END;
CREATE TRIGGER knowledge_records_immutable BEFORE UPDATE ON knowledge_records BEGIN SELECT RAISE(ABORT,'Knowledge history is immutable'); END;
CREATE TRIGGER knowledge_records_retained BEFORE DELETE ON knowledge_records BEGIN SELECT RAISE(ABORT,'Knowledge history requires explicit retention'); END;
CREATE TRIGGER knowledge_records_no_replace BEFORE INSERT ON knowledge_records WHEN EXISTS(SELECT 1 FROM knowledge_records WHERE knowledge_id=new.knowledge_id) BEGIN SELECT RAISE(ABORT,'Knowledge history cannot be replaced'); END;
CREATE TRIGGER knowledge_source_identities_immutable BEFORE UPDATE ON knowledge_source_identities BEGIN SELECT RAISE(ABORT,'Knowledge history is immutable'); END;
CREATE TRIGGER knowledge_source_identities_retained BEFORE DELETE ON knowledge_source_identities BEGIN SELECT RAISE(ABORT,'Knowledge history requires explicit retention'); END;
CREATE TRIGGER knowledge_source_identities_no_replace BEFORE INSERT ON knowledge_source_identities WHEN EXISTS(SELECT 1 FROM knowledge_source_identities WHERE knowledge_id=new.knowledge_id AND assertion_id=new.assertion_id) BEGIN SELECT RAISE(ABORT,'Knowledge history cannot be replaced'); END;
CREATE TRIGGER knowledge_versions_immutable BEFORE UPDATE ON knowledge_versions BEGIN SELECT RAISE(ABORT,'Knowledge history is immutable'); END;
CREATE TRIGGER knowledge_versions_retained BEFORE DELETE ON knowledge_versions BEGIN SELECT RAISE(ABORT,'Knowledge history requires explicit retention'); END;
CREATE TRIGGER knowledge_versions_no_replace BEFORE INSERT ON knowledge_versions WHEN EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=new.knowledge_id AND revision=new.revision) BEGIN SELECT RAISE(ABORT,'Knowledge history cannot be replaced'); END;
CREATE TRIGGER knowledge_sources_immutable BEFORE UPDATE ON knowledge_sources BEGIN SELECT RAISE(ABORT,'Knowledge history is immutable'); END;
CREATE TRIGGER knowledge_sources_retained BEFORE DELETE ON knowledge_sources BEGIN SELECT RAISE(ABORT,'Knowledge history requires explicit retention'); END;
CREATE TRIGGER knowledge_sources_no_replace BEFORE INSERT ON knowledge_sources WHEN EXISTS(SELECT 1 FROM knowledge_sources WHERE knowledge_id=new.knowledge_id AND revision=new.revision AND assertion_id=new.assertion_id) BEGIN SELECT RAISE(ABORT,'Knowledge history cannot be replaced'); END;
CREATE TRIGGER knowledge_commands_immutable BEFORE UPDATE ON knowledge_commands BEGIN SELECT RAISE(ABORT,'Knowledge history is immutable'); END;
CREATE TRIGGER knowledge_commands_retained BEFORE DELETE ON knowledge_commands BEGIN SELECT RAISE(ABORT,'Knowledge history requires explicit retention'); END;
CREATE TRIGGER knowledge_commands_no_replace BEFORE INSERT ON knowledge_commands WHEN EXISTS(SELECT 1 FROM knowledge_commands WHERE principal=new.principal AND command_id=new.command_id) BEGIN SELECT RAISE(ABORT,'Knowledge history cannot be replaced'); END;
