-- Opt-in, metadata-only receipts for versions delivered by the audited route.
CREATE TABLE knowledge_audit_deliveries (
    sequence INTEGER PRIMARY KEY,
    delivery_id TEXT NOT NULL UNIQUE CHECK(length(delivery_id)=36),
    project_scope TEXT NOT NULL CHECK(length(project_scope) BETWEEN 9 AND 256),
    owner_principal TEXT NOT NULL CHECK(length(owner_principal) BETWEEN 1 AND 256),
    grant_id TEXT NOT NULL CHECK(length(grant_id) IN (0,36)),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 256),
    run_id TEXT NOT NULL CHECK(length(run_id)=36),
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    offered_at INTEGER NOT NULL CHECK(offered_at>0),
    published_at INTEGER CHECK(published_at>=offered_at),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE INDEX knowledge_audit_project_history
    ON knowledge_audit_deliveries(owner_principal,project_scope,knowledge_id,sequence);
CREATE TABLE knowledge_audit_actions (
    delivery_id TEXT NOT NULL REFERENCES knowledge_audit_deliveries(delivery_id),
    action_id TEXT NOT NULL CHECK(length(action_id)=36),
    reported_use TEXT NOT NULL CHECK(reported_use IN ('used','not_used')),
    outcome TEXT NOT NULL CHECK(outcome IN ('','unknown','success','failure','partial')),
    reported_at INTEGER NOT NULL CHECK(reported_at>0),
    PRIMARY KEY(delivery_id,action_id)
) STRICT;
CREATE TRIGGER knowledge_audit_delivery_insert BEFORE INSERT ON knowledge_audit_deliveries BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_audit_deliveries WHERE sequence=new.sequence OR delivery_id=new.delivery_id)
        OR NOT EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=new.knowledge_id AND revision=new.revision AND status='accepted')
        THEN RAISE(ABORT,'invalid Knowledge delivery identity') END;
END;
CREATE TRIGGER knowledge_audit_actions_insert BEFORE INSERT ON knowledge_audit_actions
WHEN EXISTS(SELECT 1 FROM knowledge_audit_actions WHERE delivery_id=new.delivery_id AND action_id=new.action_id) BEGIN
    SELECT RAISE(ABORT,'Knowledge action report is immutable');
END;
CREATE TRIGGER knowledge_audit_delivery_update BEFORE UPDATE ON knowledge_audit_deliveries
WHEN old.published_at IS NOT NULL OR new.published_at IS NULL OR
    new.sequence<>old.sequence OR new.delivery_id<>old.delivery_id OR new.project_scope<>old.project_scope OR
    new.owner_principal<>old.owner_principal OR new.grant_id<>old.grant_id OR new.actor<>old.actor OR
    new.run_id<>old.run_id OR new.knowledge_id<>old.knowledge_id OR new.revision<>old.revision OR
    new.offered_at<>old.offered_at BEGIN
    SELECT RAISE(ABORT,'Knowledge delivery is immutable');
END;
CREATE TRIGGER knowledge_audit_delivery_delete BEFORE DELETE ON knowledge_audit_deliveries BEGIN
    SELECT RAISE(ABORT,'Knowledge delivery retention requires a policy');
END;
CREATE TRIGGER knowledge_audit_action_update BEFORE UPDATE ON knowledge_audit_actions BEGIN
    SELECT RAISE(ABORT,'Knowledge action report is immutable');
END;
CREATE TRIGGER knowledge_audit_action_delete BEFORE DELETE ON knowledge_audit_actions BEGIN
    SELECT RAISE(ABORT,'Knowledge action retention requires a policy');
END;
