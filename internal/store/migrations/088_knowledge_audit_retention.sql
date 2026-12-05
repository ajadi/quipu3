-- Owner-authorized, bounded pruning of audit metadata. Original Knowledge,
-- Assertion/Evidence versions and all non-audit history remain in their ledgers.
CREATE TABLE knowledge_audit_retention (
    owner_principal TEXT NOT NULL CHECK(length(owner_principal) BETWEEN 1 AND 256),
    project_scope TEXT NOT NULL CHECK(length(project_scope) BETWEEN 9 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    before_at INTEGER NOT NULL CHECK(before_at>0),
    batch_limit INTEGER NOT NULL CHECK(batch_limit BETWEEN 1 AND 64),
    sequences TEXT NOT NULL CHECK(json_valid(sequences) AND json_type(sequences)='array'),
    through_sequence INTEGER NOT NULL CHECK(through_sequence>=0),
    delivery_count INTEGER NOT NULL CHECK(delivery_count BETWEEN 0 AND batch_limit AND json_array_length(sequences)=delivery_count),
    action_count INTEGER NOT NULL CHECK(action_count BETWEEN 0 AND delivery_count*16),
    more INTEGER NOT NULL CHECK(more IN (0,1) AND (more=0 OR delivery_count=batch_limit)),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>=before_at),
    completed INTEGER NOT NULL DEFAULT 0 CHECK(completed IN (0,1)),
    PRIMARY KEY(owner_principal,project_scope,command_id)
) STRICT;
CREATE INDEX knowledge_audit_retention_high_water ON knowledge_audit_retention(through_sequence);
CREATE INDEX knowledge_audit_retention_scan ON knowledge_audit_deliveries(owner_principal,project_scope,sequence);

DROP TRIGGER knowledge_audit_delivery_delete;
CREATE TRIGGER knowledge_audit_delivery_delete BEFORE DELETE ON knowledge_audit_deliveries
WHEN NOT EXISTS (
    SELECT 1 FROM knowledge_audit_retention r, json_each(r.sequences) item
    WHERE r.completed=0 AND r.owner_principal=old.owner_principal
        AND r.project_scope=old.project_scope AND item.value=old.sequence
) BEGIN
    SELECT RAISE(ABORT,'Knowledge delivery retention requires an approved batch');
END;

DROP TRIGGER knowledge_audit_action_delete;
CREATE TRIGGER knowledge_audit_action_delete BEFORE DELETE ON knowledge_audit_actions
WHEN NOT EXISTS (
    SELECT 1 FROM knowledge_audit_deliveries d
    JOIN knowledge_audit_retention r ON r.owner_principal=d.owner_principal AND r.project_scope=d.project_scope
    JOIN json_each(r.sequences) item ON item.value=d.sequence
    WHERE d.delivery_id=old.delivery_id AND r.completed=0
) BEGIN
    SELECT RAISE(ABORT,'Knowledge action retention requires an approved batch');
END;

CREATE TRIGGER knowledge_audit_retention_insert BEFORE INSERT ON knowledge_audit_retention BEGIN
    SELECT CASE WHEN new.completed<>0 OR EXISTS (
            SELECT 1 FROM knowledge_audit_retention
            WHERE owner_principal=new.owner_principal AND project_scope=new.project_scope AND command_id=new.command_id
        ) OR new.through_sequence<>coalesce((SELECT max(value) FROM json_each(new.sequences)),0)
        OR new.delivery_count<>(SELECT count(DISTINCT value) FROM json_each(new.sequences))
        OR EXISTS (
            SELECT 1 FROM json_each(new.sequences) item
            LEFT JOIN knowledge_audit_deliveries d ON d.sequence=item.value
            WHERE item.type<>'integer' OR d.sequence IS NULL OR d.owner_principal<>new.owner_principal
                OR d.project_scope<>new.project_scope OR d.offered_at>=new.before_at OR d.published_at>=new.before_at
                OR EXISTS (SELECT 1 FROM knowledge_audit_actions a WHERE a.delivery_id=d.delivery_id AND a.reported_at>=new.before_at)
        ) OR new.action_count<>(
            SELECT count(*) FROM json_each(new.sequences) item
            JOIN knowledge_audit_deliveries d ON d.sequence=item.value
            JOIN knowledge_audit_actions a ON a.delivery_id=d.delivery_id
        ) THEN RAISE(ABORT,'invalid Knowledge audit retention batch') END;
END;

CREATE TRIGGER knowledge_audit_retention_apply AFTER INSERT ON knowledge_audit_retention BEGIN
    DELETE FROM knowledge_audit_actions WHERE delivery_id IN (
        SELECT d.delivery_id FROM knowledge_audit_deliveries d JOIN json_each(new.sequences) item ON item.value=d.sequence
    );
    DELETE FROM knowledge_audit_deliveries WHERE sequence IN (SELECT value FROM json_each(new.sequences));
    UPDATE knowledge_audit_retention SET completed=1
    WHERE owner_principal=new.owner_principal AND project_scope=new.project_scope AND command_id=new.command_id;
END;

CREATE TRIGGER knowledge_audit_retention_immutable BEFORE UPDATE OF
    owner_principal,project_scope,command_id,before_at,batch_limit,sequences,through_sequence,delivery_count,action_count,more,recorded_at
ON knowledge_audit_retention BEGIN
    SELECT RAISE(ABORT,'Knowledge audit retention receipt is immutable');
END;
CREATE TRIGGER knowledge_audit_retention_complete BEFORE UPDATE OF completed ON knowledge_audit_retention
WHEN old.completed<>0 OR new.completed<>1 BEGIN
    SELECT RAISE(ABORT,'invalid Knowledge audit retention completion');
END;
CREATE TRIGGER knowledge_audit_retention_delete BEFORE DELETE ON knowledge_audit_retention BEGIN
    SELECT RAISE(ABORT,'Knowledge audit retention receipt is retained');
END;
