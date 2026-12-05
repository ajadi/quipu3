-- DESIGN DRAFT ONLY. Not installed; does not certify enrollment or completeness.
CREATE TABLE erasure_basis_guard_projection (
    owner_atom_id TEXT NOT NULL PRIMARY KEY CHECK(length(CAST(owner_atom_id AS BLOB))=36),
    guard_revision INTEGER NOT NULL CHECK(typeof(guard_revision)='integer' AND guard_revision>0),
    native_guard_sha256 TEXT NOT NULL CHECK(length(native_guard_sha256)=64 AND native_guard_sha256 NOT GLOB '*[^0-9a-f]*'),
    reference_count INTEGER NOT NULL CHECK(typeof(reference_count)='integer' AND reference_count>=0 AND reference_count<=65794),
    FOREIGN KEY(owner_atom_id) REFERENCES object_guards(atom_id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE erasure_basis_guard_references (
    owner_atom_id TEXT NOT NULL CHECK(length(CAST(owner_atom_id AS BLOB))=36),
    relation TEXT NOT NULL CHECK(relation IN ('endpoint','source','restriction')),
    ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal>=0 AND ordinal<65536),
    dependency_family TEXT NOT NULL CHECK(dependency_family IN ('atoms','scope_registry')),
    dependency_id TEXT NOT NULL CHECK(length(CAST(dependency_id AS BLOB)) BETWEEN 1 AND 520),
    dependency_revision INTEGER NOT NULL CHECK(typeof(dependency_revision)='integer'),
    source_role TEXT NOT NULL CHECK(length(CAST(source_role AS BLOB))<=512),
    PRIMARY KEY(owner_atom_id,relation,ordinal),
    FOREIGN KEY(owner_atom_id) REFERENCES erasure_basis_guard_projection(owner_atom_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((relation='source' AND dependency_family='atoms' AND dependency_revision>0 AND ordinal<256 AND length(CAST(dependency_id AS BLOB))=36)
       OR (relation='endpoint' AND dependency_family='atoms' AND dependency_revision=0 AND source_role='' AND ordinal<2 AND length(CAST(dependency_id AS BLOB))=36)
       OR (relation='restriction' AND dependency_family='scope_registry' AND dependency_revision=0 AND source_role=''))
);
CREATE INDEX erasure_basis_guard_references_reverse
    ON erasure_basis_guard_references(dependency_family,dependency_id,dependency_revision,owner_atom_id);

-- checked only means this projection inventory was verified, never full164 coverage.
CREATE TABLE erasure_basis_guard_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),checked INTEGER NOT NULL CHECK(checked IN (0,1)));
INSERT INTO erasure_basis_guard_state VALUES(1,0);
CREATE TABLE erasure_basis_guard_pending(owner_atom_id TEXT PRIMARY KEY NOT NULL);
CREATE TRIGGER guard_pending_object_guards_insert AFTER INSERT ON object_guards BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.atom_id);
END;
CREATE TRIGGER guard_pending_object_guards_update AFTER UPDATE ON object_guards BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.atom_id);
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.atom_id);
END;
CREATE TRIGGER guard_pending_object_guards_delete AFTER DELETE ON object_guards BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_projection_insert AFTER INSERT ON erasure_basis_guard_projection BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.owner_atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_projection_update AFTER UPDATE ON erasure_basis_guard_projection BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.owner_atom_id);
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.owner_atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_projection_delete AFTER DELETE ON erasure_basis_guard_projection BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.owner_atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_references_insert AFTER INSERT ON erasure_basis_guard_references BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.owner_atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_references_update AFTER UPDATE ON erasure_basis_guard_references BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.owner_atom_id);
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(NEW.owner_atom_id);
END;
CREATE TRIGGER guard_pending_erasure_basis_guard_references_delete AFTER DELETE ON erasure_basis_guard_references BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending(owner_atom_id) VALUES(OLD.owner_atom_id);
END;

-- A native target appearing without its guard must invalidate inverse coverage.
CREATE TRIGGER guard_pending_atoms_insert AFTER INSERT ON atoms WHEN NEW.authorization_model<>'legacy' BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending VALUES(NEW.id);
END;
CREATE TRIGGER guard_pending_atoms_update AFTER UPDATE ON atoms BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending SELECT OLD.id WHERE OLD.authorization_model<>'legacy';
 INSERT OR IGNORE INTO erasure_basis_guard_pending SELECT NEW.id WHERE NEW.authorization_model<>'legacy';
END;
CREATE TRIGGER guard_pending_atoms_delete AFTER DELETE ON atoms WHEN OLD.authorization_model<>'legacy' BEGIN
 INSERT OR IGNORE INTO erasure_basis_guard_pending VALUES(OLD.id);
END;
