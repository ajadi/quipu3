-- Target objects are isolated from every physical-scope compatibility reader.
-- Historical objects are adopted only by the separately reviewed TASK-090 path.
ALTER TABLE atoms ADD COLUMN authorization_model TEXT NOT NULL DEFAULT 'legacy'
    CHECK(authorization_model IN ('legacy','scope-policy-v1'));
CREATE TRIGGER atom_authorization_model_immutable BEFORE UPDATE OF authorization_model ON atoms BEGIN
    SELECT CASE WHEN new.authorization_model<>old.authorization_model
        THEN RAISE(ABORT,'authorization model migration requires explicit adoption') END;
END;

-- Compatibility BM25 corpus statistics must not reveal target-object presence.
CREATE VIEW legacy_fts_content AS SELECT rowid,content_folded FROM atoms WHERE authorization_model='legacy';
CREATE VIRTUAL TABLE legacy_atom_fts USING fts5(content_folded,content='legacy_fts_content',content_rowid='rowid');
INSERT INTO legacy_atom_fts(legacy_atom_fts) VALUES('rebuild');
CREATE TRIGGER legacy_atoms_fts_insert AFTER INSERT ON atoms WHEN new.authorization_model='legacy' BEGIN
    INSERT INTO legacy_atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
CREATE TRIGGER legacy_atoms_fts_update AFTER UPDATE OF content ON atoms WHEN new.authorization_model='legacy' BEGIN
    INSERT INTO legacy_atom_fts(legacy_atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
    INSERT INTO legacy_atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
CREATE TRIGGER legacy_atoms_fts_delete AFTER DELETE ON atoms WHEN old.authorization_model='legacy' BEGIN
    INSERT INTO legacy_atom_fts(legacy_atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
END;
DROP TRIGGER atoms_origin_membership;
CREATE TRIGGER atoms_origin_membership AFTER INSERT ON atoms WHEN new.authorization_model='legacy' BEGIN
    INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at)
        VALUES(new.id,(SELECT scope_id FROM legacy_scope_bindings WHERE physical_scope=new.scope_key),
            1,1,'compat:v1','initial admitted v1 write','scope-policy-v1',new.created_at);
END;

CREATE TABLE authorization_config (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),
    configuration TEXT NOT NULL CHECK(json_valid(configuration) AND length(CAST(configuration AS BLOB))<=65536),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    reason TEXT NOT NULL CHECK(length(trim(reason))>0),
    changed_at INTEGER NOT NULL
);
INSERT INTO authorization_config VALUES(1,1,
    '{"version":"scope-policy-v1","bindings":[],"grants":[],"denies":[],"promotions":[]}',
    'migration:008','fail closed until owner configures policy',0);
CREATE TABLE authorization_events (
    revision INTEGER PRIMARY KEY,
    configuration TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    changed_at INTEGER NOT NULL
);
INSERT INTO authorization_events SELECT revision,configuration,actor,reason,changed_at FROM authorization_config;
CREATE TRIGGER authorization_config_revision BEFORE UPDATE ON authorization_config BEGIN
    SELECT CASE WHEN new.singleton<>old.singleton OR new.revision<>old.revision+1 OR new.changed_at<old.changed_at
        THEN RAISE(ABORT,'invalid authorization revision') END;
END;
CREATE TRIGGER authorization_config_required BEFORE DELETE ON authorization_config BEGIN
    SELECT RAISE(ABORT,'authorization configuration is required');
END;
CREATE TRIGGER authorization_config_audit AFTER UPDATE ON authorization_config BEGIN
    INSERT INTO authorization_events VALUES(new.revision,new.configuration,new.actor,new.reason,new.changed_at);
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
CREATE TRIGGER authorization_events_immutable BEFORE UPDATE ON authorization_events BEGIN
    SELECT RAISE(ABORT,'authorization audit is immutable');
END;
CREATE TRIGGER authorization_events_required BEFORE DELETE ON authorization_events BEGIN
    SELECT RAISE(ABORT,'authorization audit is required');
END;

CREATE TABLE object_guards (
    atom_id TEXT PRIMARY KEY REFERENCES atoms(id),
    revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>0),
    guard TEXT NOT NULL CHECK(json_valid(guard) AND length(CAST(guard AS BLOB))<=65536)
);
CREATE TRIGGER object_guard_target BEFORE INSERT ON object_guards BEGIN
    SELECT CASE WHEN new.revision<>1 OR NOT EXISTS(SELECT 1 FROM atoms WHERE id=new.atom_id AND authorization_model='scope-policy-v1')
        THEN RAISE(ABORT,'guard requires a target object and initial revision') END;
END;
CREATE TRIGGER object_guard_revision BEFORE UPDATE ON object_guards BEGIN
    SELECT CASE WHEN new.atom_id<>old.atom_id OR new.revision<>old.revision+1
        THEN RAISE(ABORT,'invalid guard revision') END;
END;
CREATE TRIGGER object_guard_required BEFORE DELETE ON object_guards BEGIN
    SELECT RAISE(ABORT,'disclosure guard is required');
END;
CREATE TRIGGER object_guard_insert_epoch AFTER INSERT ON object_guards BEGIN
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
CREATE TRIGGER object_guard_update_epoch AFTER UPDATE ON object_guards BEGIN
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
CREATE TRIGGER target_atom_update_epoch AFTER UPDATE ON atoms WHEN new.authorization_model='scope-policy-v1' BEGIN
    UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1;
END;
