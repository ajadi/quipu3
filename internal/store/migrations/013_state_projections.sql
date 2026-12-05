-- TASK-080: authorized transient state, independent of atoms and Memory.
-- Only the authenticated admission transaction may issue an authority marker.
CREATE TABLE state_authority (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES intake_events(receipt_id),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%'),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
    admitted_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER state_authority_immutable BEFORE UPDATE ON state_authority BEGIN
    SELECT RAISE(ABORT,'state authority is immutable');
END;
CREATE TRIGGER state_authority_required BEFORE DELETE ON state_authority BEGIN
    SELECT RAISE(ABORT,'state authority requires an explicit retention policy');
END;

CREATE TABLE state_effects (
    sequence INTEGER PRIMARY KEY NOT NULL CHECK(sequence>0),
    receipt_id TEXT NOT NULL UNIQUE REFERENCES intake_events(receipt_id),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%'),
    kind TEXT NOT NULL CHECK(kind IN ('project','task','execution','endpoint','hypothesis')),
    entity_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    outcome TEXT NOT NULL CHECK(outcome IN ('accepted','unauthorized','stale','conflict','out_of_order')),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
    decided_at INTEGER NOT NULL
) STRICT;
CREATE INDEX state_effects_key ON state_effects(project_scope,kind,entity_id,sequence);
CREATE TRIGGER state_effects_immutable BEFORE UPDATE ON state_effects BEGIN
    SELECT RAISE(ABORT,'state effects are immutable');
END;
CREATE TRIGGER state_effects_required BEFORE DELETE ON state_effects BEGIN
    SELECT RAISE(ABORT,'state effects require an explicit retention policy');
END;

CREATE TABLE state_projection (
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%'),
    kind TEXT NOT NULL CHECK(kind IN ('project','task','execution','endpoint','hypothesis')),
    entity_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    status TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_sequence INTEGER NOT NULL REFERENCES state_effects(sequence),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(project_scope,kind,entity_id)
) STRICT;

CREATE TABLE state_checkpoint (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton=1),
    sequence INTEGER NOT NULL DEFAULT 0 CHECK(sequence>=0),
    horizon_sequence INTEGER NOT NULL DEFAULT 0 CHECK(horizon_sequence>=0 AND horizon_sequence<=sequence),
    updated_at INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO state_checkpoint(singleton) VALUES(1);
