-- TASK-102: bounded direct barriers and mechanical stale checkpoints only.
-- Validate normalized metadata before inventing a current dependency sidecar.
CREATE TABLE dependency_migration_check (ok INTEGER NOT NULL CHECK(ok=1)) STRICT;
INSERT INTO dependency_migration_check SELECT
    (SELECT count(*) FROM knowledge_records)<=10000
    AND (SELECT count(*) FROM knowledge_source_identities)<=160000
    AND NOT EXISTS(SELECT 1 FROM knowledge_records r LEFT JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id WHERE h.knowledge_id IS NULL)
    AND NOT EXISTS(SELECT 1 FROM knowledge_records r JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id WHERE
        r.source_count<>(SELECT count(*) FROM knowledge_source_identities f WHERE f.knowledge_id=r.knowledge_id)
        OR r.source_count<>(SELECT count(*) FROM knowledge_sources s WHERE s.knowledge_id=r.knowledge_id AND s.revision=h.revision)
        OR EXISTS(SELECT 1 FROM knowledge_source_identities f WHERE f.knowledge_id=r.knowledge_id AND NOT EXISTS(
            SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=f.knowledge_id AND s.revision=h.revision AND s.assertion_id=f.assertion_id))
        OR EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=r.knowledge_id AND s.revision=h.revision AND NOT EXISTS(
            SELECT 1 FROM knowledge_source_identities f WHERE f.knowledge_id=s.knowledge_id AND f.assertion_id=s.assertion_id)));
DROP TABLE dependency_migration_check;

CREATE INDEX knowledge_fixed_by_assertion ON knowledge_source_identities(assertion_id,knowledge_id);
CREATE TABLE knowledge_dependency_barriers (
    assertion_id TEXT PRIMARY KEY NOT NULL REFERENCES assertions(assertion_id),
    source_version INTEGER NOT NULL CHECK(source_version BETWEEN 1 AND 1024),
    dependents INTEGER NOT NULL CHECK(dependents BETWEEN 1 AND 10000),
    cursor TEXT NOT NULL CHECK(cursor='' OR length(cursor)=36),
    pending INTEGER NOT NULL CHECK(pending IN (0,1)),
    recorded_at INTEGER NOT NULL,
    FOREIGN KEY(assertion_id,source_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE TABLE knowledge_current_dependencies (
    knowledge_id TEXT NOT NULL,
    assertion_id TEXT NOT NULL REFERENCES knowledge_dependency_barriers(assertion_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    assertion_version INTEGER NOT NULL CHECK(assertion_version BETWEEN 1 AND 1024),
    role TEXT NOT NULL CHECK(role IN ('substantive','reference_only','unknown')),
    evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    PRIMARY KEY(knowledge_id,assertion_id),
    FOREIGN KEY(knowledge_id,revision,assertion_id) REFERENCES knowledge_sources(knowledge_id,revision,assertion_id)
) STRICT;
CREATE INDEX knowledge_current_by_assertion ON knowledge_current_dependencies(assertion_id,knowledge_id);
CREATE TABLE knowledge_invalidation_projection (
    knowledge_id TEXT PRIMARY KEY NOT NULL REFERENCES knowledge_records(knowledge_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    stale INTEGER NOT NULL CHECK(stale IN (0,1)),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE TABLE knowledge_invalidation_commands (
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    assertion_id TEXT NOT NULL REFERENCES knowledge_dependency_barriers(assertion_id),
    source_version INTEGER NOT NULL CHECK(source_version BETWEEN 1 AND 1024),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    first_cursor TEXT NOT NULL CHECK(first_cursor='' OR length(first_cursor)=36),
    last_cursor TEXT NOT NULL CHECK(last_cursor='' OR length(last_cursor)=36),
    finished INTEGER NOT NULL CHECK(finished IN (0,1)),
    participant_count INTEGER NOT NULL CHECK(participant_count BETWEEN 0 AND 16),
    participants_hash TEXT NOT NULL CHECK(length(participants_hash)=64 AND participants_hash NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(principal,command_id),
    FOREIGN KEY(assertion_id,source_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE INDEX knowledge_invalidation_owner ON knowledge_invalidation_commands(principal,command_id);
CREATE TABLE knowledge_invalidation_participants (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    stale INTEGER NOT NULL CHECK(stale IN (0,1)),
    PRIMARY KEY(principal,command_id,knowledge_id),
    FOREIGN KEY(principal,command_id) REFERENCES knowledge_invalidation_commands(principal,command_id),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE INDEX knowledge_invalidation_projection_witness ON knowledge_invalidation_participants(knowledge_id,revision,stale);
CREATE INDEX knowledge_invalidation_checkpoint ON knowledge_invalidation_commands(assertion_id,source_version,first_cursor,last_cursor,finished);

-- A bootstrap checkpoint has no invented correction history. Existing stale heads
-- remain stale; pending cursors may materialize them without changing their bodies.
INSERT INTO knowledge_dependency_barriers
    SELECT a.assertion_id,a.current_version,count(f.knowledge_id),'',1,v.created_at
    FROM knowledge_source_identities f JOIN assertions a ON a.assertion_id=f.assertion_id
    JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
    GROUP BY a.assertion_id;
INSERT INTO knowledge_current_dependencies
    SELECT s.knowledge_id,s.assertion_id,s.revision,s.assertion_version,s.role,s.evidence_id
    FROM knowledge_sources s JOIN knowledge_heads h ON h.knowledge_id=s.knowledge_id AND h.revision=s.revision;
INSERT INTO knowledge_invalidation_projection
    SELECT h.knowledge_id,h.revision,EXISTS(SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id
        WHERE s.knowledge_id=h.knowledge_id AND s.revision=h.revision AND s.assertion_version<>a.current_version)
    FROM knowledge_heads h;

CREATE TRIGGER dependency_before_fixed_insert BEFORE INSERT ON knowledge_source_identities
WHEN EXISTS(SELECT 1 FROM knowledge_dependency_barriers WHERE assertion_id=new.assertion_id) BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_dependency_barriers b JOIN assertions a ON a.assertion_id=b.assertion_id
        WHERE b.assertion_id=new.assertion_id AND b.source_version=a.current_version
        AND b.dependents=(SELECT count(*) FROM knowledge_source_identities WHERE assertion_id=new.assertion_id)
        AND b.dependents=(SELECT count(*) FROM knowledge_current_dependencies WHERE assertion_id=new.assertion_id))
        THEN RAISE(ABORT,'dependency registration metadata differs') END;
END;
CREATE TRIGGER dependency_projection_insert BEFORE INSERT ON knowledge_invalidation_projection BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_invalidation_projection WHERE knowledge_id=new.knowledge_id)
        OR NOT EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        OR new.stale<>EXISTS(SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id
            WHERE s.knowledge_id=new.knowledge_id AND s.revision=new.revision AND s.assertion_version<>a.current_version)
        THEN RAISE(ABORT,'dependency projection binding differs') END;
END;
CREATE TRIGGER dependency_projection_update BEFORE UPDATE ON knowledge_invalidation_projection BEGIN
    SELECT CASE WHEN new.knowledge_id<>old.knowledge_id OR NOT EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        OR NOT ((new.revision=old.revision+1 AND new.stale=0 AND NOT EXISTS(
                SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id
                WHERE s.knowledge_id=new.knowledge_id AND s.revision=new.revision AND s.assertion_version<>a.current_version))
            OR (new.revision=old.revision AND new.stale=1 AND EXISTS(
                SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id
                WHERE s.knowledge_id=new.knowledge_id AND s.revision=new.revision AND s.assertion_version<>a.current_version)
                AND EXISTS(SELECT 1 FROM knowledge_invalidation_participants WHERE knowledge_id=new.knowledge_id AND revision=new.revision AND stale=1)))
        THEN RAISE(ABORT,'dependency stale projection differs') END;
END;
CREATE TRIGGER dependency_projection_retained BEFORE DELETE ON knowledge_invalidation_projection BEGIN SELECT RAISE(ABORT,'dependency projection requires retention'); END;
CREATE TRIGGER dependency_command_insert BEFORE INSERT ON knowledge_invalidation_commands BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_invalidation_commands WHERE principal=new.principal AND command_id=new.command_id)
        OR NOT EXISTS(SELECT 1 FROM knowledge_dependency_barriers b JOIN assertions a ON a.assertion_id=b.assertion_id
            WHERE b.assertion_id=new.assertion_id AND b.source_version=new.source_version AND a.current_version=b.source_version
            AND b.cursor=new.first_cursor AND b.recorded_at<=new.recorded_at)
        OR new.last_cursor<new.first_cursor OR (new.participant_count>0 AND new.last_cursor<=new.first_cursor)
        OR (new.participant_count=0 AND (new.first_cursor<>new.last_cursor OR new.finished<>1))
        THEN RAISE(ABORT,'dependency command binding differs') END;
END;
CREATE TRIGGER dependency_command_immutable BEFORE UPDATE ON knowledge_invalidation_commands BEGIN SELECT RAISE(ABORT,'dependency command is immutable'); END;
CREATE TRIGGER dependency_command_retained BEFORE DELETE ON knowledge_invalidation_commands BEGIN SELECT RAISE(ABORT,'dependency command is retained'); END;
CREATE TRIGGER dependency_participant_insert BEFORE INSERT ON knowledge_invalidation_participants BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_invalidation_participants WHERE principal=new.principal AND command_id=new.command_id AND knowledge_id=new.knowledge_id)
        OR NOT EXISTS(SELECT 1 FROM knowledge_invalidation_commands c JOIN knowledge_heads h ON h.knowledge_id=new.knowledge_id
            JOIN knowledge_current_dependencies d ON d.knowledge_id=h.knowledge_id AND d.revision=h.revision AND d.assertion_id=c.assertion_id
            JOIN knowledge_dependency_barriers b ON b.assertion_id=c.assertion_id
            WHERE c.principal=new.principal AND c.command_id=new.command_id AND h.revision=new.revision
            AND new.knowledge_id>c.first_cursor AND new.knowledge_id<=c.last_cursor AND b.source_version=c.source_version AND b.cursor=c.first_cursor
            AND (SELECT count(*) FROM knowledge_invalidation_participants WHERE principal=new.principal AND command_id=new.command_id)<c.participant_count)
        OR new.stale<>EXISTS(SELECT 1 FROM knowledge_sources s JOIN assertions a ON a.assertion_id=s.assertion_id
            WHERE s.knowledge_id=new.knowledge_id AND s.revision=new.revision AND s.assertion_version<>a.current_version)
        THEN RAISE(ABORT,'dependency participant binding differs') END;
END;
CREATE TRIGGER dependency_participant_immutable BEFORE UPDATE ON knowledge_invalidation_participants BEGIN SELECT RAISE(ABORT,'dependency participant is immutable'); END;
CREATE TRIGGER dependency_participant_retained BEFORE DELETE ON knowledge_invalidation_participants BEGIN SELECT RAISE(ABORT,'dependency participant is retained'); END;
CREATE TRIGGER dependency_barrier_time BEFORE UPDATE OF recorded_at ON knowledge_dependency_barriers
WHEN new.source_version=old.source_version BEGIN SELECT RAISE(ABORT,'dependency source time is immutable'); END;
CREATE TRIGGER dependency_barrier_cursor BEFORE UPDATE OF cursor,pending ON knowledge_dependency_barriers
WHEN new.source_version=old.source_version AND new.dependents=old.dependents BEGIN
    SELECT CASE WHEN old.pending<>1 OR new.dependents<>old.dependents OR new.recorded_at<>old.recorded_at
        OR NOT EXISTS(SELECT 1 FROM knowledge_invalidation_commands c WHERE c.assertion_id=old.assertion_id AND c.source_version=old.source_version
            AND c.first_cursor=old.cursor AND c.last_cursor=new.cursor AND c.finished=1-new.pending
            AND c.participant_count=(SELECT count(*) FROM knowledge_invalidation_participants p WHERE p.principal=c.principal AND p.command_id=c.command_id)
            AND NOT EXISTS(SELECT 1 FROM knowledge_invalidation_participants p
                LEFT JOIN knowledge_invalidation_projection v ON v.knowledge_id=p.knowledge_id AND v.revision=p.revision
                WHERE p.principal=c.principal AND p.command_id=c.command_id AND (v.knowledge_id IS NULL OR v.stale<>p.stale))
            AND c.participant_count=(SELECT count(*) FROM (
                SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=c.assertion_id AND knowledge_id>c.first_cursor AND knowledge_id<=c.last_cursor
                UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=c.assertion_id AND knowledge_id>c.first_cursor AND knowledge_id<=c.last_cursor)))
        OR new.pending<>EXISTS(SELECT 1 FROM knowledge_source_identities WHERE assertion_id=old.assertion_id AND knowledge_id>new.cursor
            UNION ALL SELECT 1 FROM knowledge_current_dependencies WHERE assertion_id=old.assertion_id AND knowledge_id>new.cursor)
        OR new.dependents<>(SELECT count(*) FROM (SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=old.assertion_id
            UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=old.assertion_id))
        THEN RAISE(ABORT,'dependency cursor checkpoint differs') END;
END;
CREATE TRIGGER dependency_after_fixed_insert AFTER INSERT ON knowledge_source_identities BEGIN
    INSERT INTO knowledge_dependency_barriers
        SELECT a.assertion_id,a.current_version,1,'',1,v.created_at FROM assertions a
        JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
        WHERE a.assertion_id=new.assertion_id AND NOT EXISTS(SELECT 1 FROM knowledge_dependency_barriers WHERE assertion_id=new.assertion_id);
    UPDATE knowledge_dependency_barriers SET dependents=dependents+1,cursor=CASE WHEN pending=0 THEN '' ELSE cursor END,pending=1
        WHERE assertion_id=new.assertion_id AND dependents+1=(SELECT count(*) FROM knowledge_source_identities WHERE assertion_id=new.assertion_id);
END;
CREATE TRIGGER dependency_before_source_advance BEFORE UPDATE OF current_version ON assertions
WHEN new.current_version>old.current_version AND EXISTS(SELECT 1 FROM knowledge_dependency_barriers WHERE assertion_id=old.assertion_id) BEGIN
    SELECT CASE WHEN new.current_version<>old.current_version+1 OR NOT EXISTS(
        SELECT 1 FROM knowledge_dependency_barriers b JOIN assertion_versions v ON v.assertion_id=b.assertion_id AND v.version=new.current_version
        WHERE b.assertion_id=old.assertion_id AND b.source_version=old.current_version)
        THEN RAISE(ABORT,'dependency source predecessor differs') END;
END;
CREATE TRIGGER dependency_after_source_advance AFTER UPDATE OF current_version ON assertions
WHEN new.current_version>old.current_version BEGIN
    UPDATE knowledge_dependency_barriers SET source_version=new.current_version,cursor='',pending=1,
        recorded_at=(SELECT created_at FROM assertion_versions WHERE assertion_id=new.assertion_id AND version=new.current_version)
        WHERE assertion_id=new.assertion_id;
END;
-- An unsupported raw rewind deliberately leaves a mismatching barrier; readers
-- refuse it. It cannot make an older body appear current or silently heal metadata.
CREATE TRIGGER dependency_barrier_identity BEFORE UPDATE OF assertion_id ON knowledge_dependency_barriers BEGIN SELECT RAISE(ABORT,'dependency identity is immutable'); END;
CREATE TRIGGER dependency_barrier_no_replace BEFORE INSERT ON knowledge_dependency_barriers
WHEN EXISTS(SELECT 1 FROM knowledge_dependency_barriers WHERE assertion_id=new.assertion_id) BEGIN SELECT RAISE(ABORT,'dependency barrier cannot be replaced'); END;
CREATE TRIGGER dependency_barrier_retained BEFORE DELETE ON knowledge_dependency_barriers BEGIN SELECT RAISE(ABORT,'dependency barrier requires retention'); END;
CREATE TRIGGER dependency_barrier_count BEFORE UPDATE OF dependents ON knowledge_dependency_barriers BEGIN
    SELECT CASE WHEN new.dependents<>old.dependents+1 OR new.dependents<>(SELECT count(*) FROM knowledge_source_identities WHERE assertion_id=old.assertion_id)
        OR new.source_version<>old.source_version OR new.pending<>1 OR new.recorded_at<>old.recorded_at
        OR new.cursor<>CASE WHEN old.pending=0 THEN '' ELSE old.cursor END
        THEN RAISE(ABORT,'dependency count differs') END;
END;
CREATE TRIGGER dependency_barrier_version BEFORE UPDATE OF source_version ON knowledge_dependency_barriers BEGIN
    SELECT CASE WHEN new.source_version<>old.source_version+1 OR new.dependents<>old.dependents OR new.cursor<>'' OR new.pending<>1
        OR NOT EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
            WHERE a.assertion_id=old.assertion_id AND a.current_version=new.source_version AND v.created_at=new.recorded_at)
        THEN RAISE(ABORT,'dependency barrier advance differs') END;
END;
CREATE TRIGGER dependency_current_insert BEFORE INSERT ON knowledge_current_dependencies BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_current_dependencies WHERE knowledge_id=new.knowledge_id AND assertion_id=new.assertion_id)
        OR NOT EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_sources s ON s.knowledge_id=h.knowledge_id AND s.revision=h.revision
            WHERE h.knowledge_id=new.knowledge_id AND h.revision=new.revision AND s.assertion_id=new.assertion_id
            AND s.assertion_version=new.assertion_version AND s.role=new.role AND s.evidence_id=new.evidence_id)
        THEN RAISE(ABORT,'current dependency binding differs') END;
END;
CREATE TRIGGER dependency_current_immutable BEFORE UPDATE ON knowledge_current_dependencies BEGIN SELECT RAISE(ABORT,'current dependency is head maintained'); END;
CREATE TRIGGER dependency_current_delete BEFORE DELETE ON knowledge_current_dependencies
WHEN EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=old.knowledge_id AND revision=old.revision) BEGIN SELECT RAISE(ABORT,'current dependency is required'); END;
CREATE TRIGGER dependency_after_knowledge_insert AFTER INSERT ON knowledge_heads BEGIN
    INSERT INTO knowledge_current_dependencies
        SELECT knowledge_id,assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=new.knowledge_id AND revision=new.revision;
    INSERT INTO knowledge_invalidation_projection VALUES(new.knowledge_id,new.revision,0);
END;
CREATE TRIGGER dependency_after_knowledge_update AFTER UPDATE ON knowledge_heads BEGIN
    DELETE FROM knowledge_current_dependencies WHERE knowledge_id=new.knowledge_id;
    INSERT INTO knowledge_current_dependencies
        SELECT knowledge_id,assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=new.knowledge_id AND revision=new.revision;
    UPDATE knowledge_invalidation_projection SET revision=new.revision,stale=0 WHERE knowledge_id=new.knowledge_id;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_invalidation_projection WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'dependency projection is missing') END;
END;
