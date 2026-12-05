-- Canonical memberships do not confer authority. TASK-064 supplies authenticated
-- grants/denies; the legacy physical origin stays intact for v1 compatibility.
CREATE TABLE policy_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    epoch INTEGER NOT NULL CHECK(typeof(epoch)='integer' AND epoch>0)
);
INSERT INTO policy_state VALUES(1,1);
CREATE TRIGGER policy_epoch_monotonic BEFORE UPDATE ON policy_state BEGIN
    SELECT CASE WHEN new.singleton<>old.singleton OR new.epoch<>old.epoch+1
        THEN RAISE(ABORT,'policy epoch must advance exactly once') END;
END;
CREATE TRIGGER policy_epoch_required BEFORE DELETE ON policy_state BEGIN
    SELECT RAISE(ABORT,'policy epoch is required');
END;

CREATE TABLE scope_registry (
    scope_id TEXT PRIMARY KEY NOT NULL,
    family TEXT NOT NULL CHECK(family IN ('user','project','domain')),
    local_id TEXT NOT NULL CHECK(length(trim(local_id))>0),
    CHECK(scope_id=family || ':' || local_id)
);
CREATE TRIGGER scope_registry_immutable BEFORE UPDATE ON scope_registry BEGIN
    SELECT RAISE(ABORT,'registered scope identity is immutable');
END;
CREATE TRIGGER scope_registry_required BEFORE DELETE ON scope_registry BEGIN
    SELECT RAISE(ABORT,'registered scope identity is historical');
END;
CREATE TRIGGER scope_registry_epoch AFTER INSERT ON scope_registry BEGIN
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
-- Reserved historical owner scope, NOT an authenticated principal binding.
INSERT INTO scope_registry SELECT 'user:' || core_id,'user',core_id FROM core_metadata;
INSERT INTO scope_registry SELECT 'project:' || project_id,'project',project_id FROM project_registry;
INSERT OR IGNORE INTO scope_registry
    SELECT scope_key,'project',project_id FROM scopes WHERE mode='project';

CREATE TABLE legacy_scope_bindings (
    physical_scope TEXT PRIMARY KEY NOT NULL REFERENCES scopes(scope_key),
    scope_id TEXT NOT NULL REFERENCES scope_registry(scope_id)
);
INSERT INTO legacy_scope_bindings
    SELECT scope_key,CASE WHEN mode='project' THEN scope_key
        ELSE 'user:' || (SELECT core_id FROM core_metadata WHERE singleton=1) END FROM scopes;
CREATE TRIGGER legacy_binding_immutable BEFORE UPDATE ON legacy_scope_bindings BEGIN
    SELECT RAISE(ABORT,'historical scope binding is immutable');
END;
CREATE TRIGGER legacy_binding_required BEFORE DELETE ON legacy_scope_bindings BEGIN
    SELECT RAISE(ABORT,'historical scope binding is required');
END;
CREATE TRIGGER legacy_scope_insert AFTER INSERT ON scopes BEGIN
    INSERT OR IGNORE INTO scope_registry(scope_id,family,local_id)
        SELECT new.scope_key,'project',new.project_id WHERE new.mode='project';
    INSERT INTO legacy_scope_bindings(physical_scope,scope_id)
        VALUES(new.scope_key,CASE WHEN new.mode='project' THEN new.scope_key
            ELSE 'user:' || (SELECT core_id FROM core_metadata WHERE singleton=1) END);
END;
CREATE TRIGGER project_registry_membership_scope AFTER INSERT ON project_registry BEGIN
    INSERT OR IGNORE INTO scope_registry(scope_id,family,local_id)
        VALUES('project:' || new.project_id,'project',new.project_id);
END;

CREATE TABLE atom_memberships (
    atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE CASCADE,
    scope_id TEXT NOT NULL REFERENCES scope_registry(scope_id),
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    reason TEXT NOT NULL CHECK(length(trim(reason))>0),
    policy_version TEXT NOT NULL CHECK(length(trim(policy_version))>0),
    changed_at INTEGER NOT NULL,
    PRIMARY KEY(atom_id,scope_id)
);
CREATE INDEX memberships_scope_active ON atom_memberships(scope_id,active,atom_id);
CREATE TABLE membership_events (
    event_id INTEGER PRIMARY KEY,
    atom_id TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('insert','update','delete')),
    active INTEGER NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    UNIQUE(atom_id,scope_id,revision)
);
CREATE TRIGGER membership_events_immutable BEFORE UPDATE ON membership_events BEGIN
    SELECT RAISE(ABORT,'membership audit is immutable');
END;
CREATE TRIGGER membership_events_required BEFORE DELETE ON membership_events BEGIN
    SELECT RAISE(ABORT,'membership audit is required');
END;
CREATE TRIGGER membership_initial_revision BEFORE INSERT ON atom_memberships BEGIN
    SELECT CASE WHEN new.revision<>1 THEN RAISE(ABORT,'initial membership revision must be one') END;
END;
CREATE TRIGGER membership_revision BEFORE UPDATE ON atom_memberships BEGIN
    SELECT CASE WHEN new.atom_id<>old.atom_id OR new.scope_id<>old.scope_id
        OR new.revision<>old.revision+1 OR new.changed_at<old.changed_at
        THEN RAISE(ABORT,'invalid membership revision') END;
END;
CREATE TRIGGER membership_insert_audit AFTER INSERT ON atom_memberships BEGIN
    INSERT INTO membership_events(atom_id,scope_id,revision,action,active,actor,reason,policy_version,occurred_at)
        VALUES(new.atom_id,new.scope_id,new.revision,'insert',new.active,new.actor,new.reason,new.policy_version,new.changed_at);
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
CREATE TRIGGER membership_update_audit AFTER UPDATE ON atom_memberships BEGIN
    INSERT INTO membership_events(atom_id,scope_id,revision,action,active,actor,reason,policy_version,occurred_at)
        VALUES(new.atom_id,new.scope_id,new.revision,'update',new.active,new.actor,new.reason,new.policy_version,new.changed_at);
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
CREATE TRIGGER membership_delete_audit AFTER DELETE ON atom_memberships BEGIN
    INSERT INTO membership_events(atom_id,scope_id,revision,action,active,actor,reason,policy_version,occurred_at)
        VALUES(old.atom_id,old.scope_id,old.revision+1,'delete',0,'storage:delete',
            'membership removed from canonical storage',old.policy_version,
            max(old.changed_at,CAST(unixepoch('subsec')*1000000 AS INTEGER)));
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
INSERT INTO atom_memberships
    SELECT a.id,b.scope_id,1,1,'migration:007','preserve legacy origin','scope-policy-v1',a.updated_at
        FROM atoms a JOIN legacy_scope_bindings b ON b.physical_scope=a.scope_key;
CREATE TRIGGER atoms_origin_membership AFTER INSERT ON atoms BEGIN
    INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at)
        VALUES(new.id,(SELECT scope_id FROM legacy_scope_bindings WHERE physical_scope=new.scope_key),
            1,1,'compat:v1','initial admitted v1 write','scope-policy-v1',new.created_at);
END;
