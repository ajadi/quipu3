-- Draft081: private authenticated policy-scope read index; no enrollment.
CREATE TABLE erasure_basis_policy_scope_header(
 owner_revision INTEGER PRIMARY KEY CHECK(typeof(owner_revision)='integer' AND owner_revision>0),
 native_sha256 TEXT NOT NULL CHECK(typeof(native_sha256)='text' AND length(native_sha256)=64 AND native_sha256 NOT GLOB '*[^0-9a-f]*'),
 reference_count INTEGER NOT NULL CHECK(typeof(reference_count)='integer' AND reference_count BETWEEN 0 AND 65536),
 FOREIGN KEY(owner_revision) REFERENCES authorization_events(revision) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE erasure_basis_policy_scope_refs(
 owner_revision INTEGER NOT NULL CHECK(typeof(owner_revision)='integer' AND owner_revision>0),
 scope_id TEXT NOT NULL CHECK(typeof(scope_id)='text' AND length(CAST(scope_id AS BLOB)) BETWEEN 1 AND 520),
 PRIMARY KEY(owner_revision,scope_id),
 FOREIGN KEY(owner_revision) REFERENCES erasure_basis_policy_scope_header(owner_revision) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX erasure_basis_policy_scope_reverse ON erasure_basis_policy_scope_refs(scope_id,owner_revision);
CREATE TABLE erasure_basis_policy_scope_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),checked INTEGER NOT NULL CHECK(typeof(checked)='integer' AND checked IN(0,1)));
INSERT INTO erasure_basis_policy_scope_state VALUES(1,0);
CREATE TABLE erasure_basis_policy_scope_pending(owner_revision INTEGER PRIMARY KEY CHECK(typeof(owner_revision)='integer' AND owner_revision>0));
CREATE TRIGGER policy_scope_pending_authorization_events_insert AFTER INSERT ON authorization_events BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.revision);
END;
CREATE TRIGGER policy_scope_pending_authorization_events_update AFTER UPDATE ON authorization_events BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.revision);
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.revision);
END;
CREATE TRIGGER policy_scope_pending_authorization_events_delete AFTER DELETE ON authorization_events BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_header_insert AFTER INSERT ON erasure_basis_policy_scope_header BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.owner_revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_header_update AFTER UPDATE ON erasure_basis_policy_scope_header BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.owner_revision);
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.owner_revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_header_delete AFTER DELETE ON erasure_basis_policy_scope_header BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.owner_revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_refs_insert AFTER INSERT ON erasure_basis_policy_scope_refs BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.owner_revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_refs_update AFTER UPDATE ON erasure_basis_policy_scope_refs BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.owner_revision);
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(NEW.owner_revision);
END;
CREATE TRIGGER policy_scope_pending_erasure_basis_policy_scope_refs_delete AFTER DELETE ON erasure_basis_policy_scope_refs BEGIN
 INSERT OR IGNORE INTO erasure_basis_policy_scope_pending VALUES(OLD.owner_revision);
END;
