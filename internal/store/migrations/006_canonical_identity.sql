-- A Core identity is independent from the database path and a project identity.  The
-- random value is installed by the store in this migration's transaction, so a
-- failed bootstrap cannot leave a partly applied migration ledger.
CREATE TABLE core_metadata (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    core_id TEXT NOT NULL UNIQUE
);

CREATE TRIGGER core_metadata_immutable
BEFORE UPDATE ON core_metadata
BEGIN
    SELECT RAISE(ABORT, 'core identity is immutable');
END;

CREATE TRIGGER core_metadata_required
BEFORE DELETE ON core_metadata
BEGIN
    SELECT RAISE(ABORT, 'core identity is required');
END;

-- This is deliberately only a registry.  TASK-077 owns the membership schema and
-- must not be folded into identity bootstrap.
CREATE TABLE project_registry (
    project_id TEXT PRIMARY KEY
);

-- Existing project scopes remain accessible after the forward migration.  A scope
-- row is historical evidence that this store already knew the project; no content or
-- membership relationship is inferred here.
INSERT INTO project_registry(project_id)
    SELECT DISTINCT project_id
    FROM scopes
    WHERE mode = 'project' AND project_id IS NOT NULL;
