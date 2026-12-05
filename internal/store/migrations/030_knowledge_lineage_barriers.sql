-- TASK-102: durable, coalesced traversal origins. No recursive descendant writes.
CREATE TABLE lineage_barrier_migration_check (ok INTEGER NOT NULL CHECK(ok=1)) STRICT;
INSERT INTO lineage_barrier_migration_check SELECT
    (SELECT count(*) FROM knowledge_records)<=10000
    AND NOT EXISTS(SELECT 1 FROM knowledge_records r LEFT JOIN knowledge_heads h
        ON h.knowledge_id=r.knowledge_id WHERE h.knowledge_id IS NULL)
    AND NOT EXISTS(SELECT 1 FROM knowledge_heads h LEFT JOIN knowledge_parent_bindings b
        ON b.knowledge_id=h.knowledge_id AND b.revision=h.revision
        WHERE b.knowledge_id IS NULL OR b.parent_count<>(SELECT count(*)
            FROM knowledge_parent_edges e WHERE e.knowledge_id=h.knowledge_id AND e.revision=h.revision));
DROP TABLE lineage_barrier_migration_check;

CREATE TABLE knowledge_lineage_barriers (
    knowledge_id TEXT PRIMARY KEY NOT NULL REFERENCES knowledge_records(knowledge_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    recorded_at INTEGER NOT NULL,
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
-- Bootstrap is work inventory, not fabricated correction/publication history.
INSERT INTO knowledge_lineage_barriers SELECT knowledge_id,revision,recorded_at FROM knowledge_heads;

CREATE TRIGGER knowledge_lineage_barrier_insert BEFORE INSERT ON knowledge_lineage_barriers BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=new.knowledge_id
        AND h.revision=new.revision AND h.recorded_at=new.recorded_at)
        THEN RAISE(ABORT,'lineage barrier differs from head') END;
END;
CREATE TRIGGER knowledge_lineage_barrier_update BEFORE UPDATE ON knowledge_lineage_barriers BEGIN
    SELECT CASE WHEN new.knowledge_id<>old.knowledge_id OR new.revision<>old.revision+1
        OR NOT EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=new.knowledge_id
            AND h.revision=new.revision AND h.recorded_at=new.recorded_at)
        THEN RAISE(ABORT,'lineage barrier advance differs from head') END;
END;
CREATE TRIGGER knowledge_lineage_barrier_retained BEFORE DELETE ON knowledge_lineage_barriers BEGIN
    SELECT RAISE(ABORT,'lineage barrier is retained');
END;
CREATE TRIGGER knowledge_lineage_head_insert AFTER INSERT ON knowledge_heads BEGIN
    INSERT INTO knowledge_lineage_barriers VALUES(new.knowledge_id,new.revision,new.recorded_at);
END;
CREATE TRIGGER knowledge_lineage_head_before_update BEFORE UPDATE ON knowledge_heads BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_lineage_barriers b
        WHERE b.knowledge_id=old.knowledge_id AND b.revision=old.revision AND b.recorded_at=old.recorded_at)
        THEN RAISE(ABORT,'lineage barrier witness is unavailable') END;
END;
CREATE TRIGGER knowledge_lineage_head_update AFTER UPDATE ON knowledge_heads BEGIN
    UPDATE knowledge_lineage_barriers SET revision=new.revision,recorded_at=new.recorded_at
        WHERE knowledge_id=new.knowledge_id;
END;
