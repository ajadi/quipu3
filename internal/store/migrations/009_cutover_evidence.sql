-- A future authorized importer must describe adoption honestly rather than invent
-- a created/updated event. Preserve every existing event and rowid; no adoption is
-- performed by this ordinary schema upgrade. No table refers to events as a parent.
CREATE TABLE events_v9 (
    id TEXT PRIMARY KEY NOT NULL,
    command_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    atom_id TEXT NOT NULL,
    atom_revision INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('created','updated','superseded','contradicted','merged','invalidated','expired','adopted')),
    occurred_at INTEGER NOT NULL,
    payload_version INTEGER NOT NULL CHECK(payload_version=1),
    payload TEXT NOT NULL CHECK(json_valid(payload)),
    UNIQUE(atom_id,atom_revision),
    FOREIGN KEY(atom_id,scope_key) REFERENCES atoms(id,scope_key)
);
INSERT INTO events_v9(rowid,id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload)
    SELECT rowid,id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload FROM events;
DROP TABLE events;
ALTER TABLE events_v9 RENAME TO events;
CREATE INDEX events_scope ON events(scope_key,occurred_at,id);

-- Flat migration evidence. These empty tables confer no authority and have no live atom FK.
-- A seal binds retained evidence; executable cutover additionally requires its own verified gates.
CREATE TABLE cutover_runs (
    run_id TEXT NOT NULL CHECK(length(run_id)=36) PRIMARY KEY,
    format INTEGER NOT NULL CHECK(format=1),
    target_core_id TEXT NOT NULL CHECK(length(target_core_id)=36) UNIQUE,
    plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'),
    decision_digest TEXT NOT NULL CHECK(length(decision_digest)=64 AND decision_digest NOT GLOB '*[^0-9a-f]*'),
    expected_manifest_digest TEXT NOT NULL CHECK(length(expected_manifest_digest)=64 AND expected_manifest_digest NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 8192),
    reason TEXT NOT NULL CHECK(length(CAST(reason AS BLOB)) BETWEEN 1 AND 8192),
    created_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER cutover_runs_immutable BEFORE UPDATE ON cutover_runs BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_runs_required BEFORE DELETE ON cutover_runs BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

CREATE TABLE cutover_origins (
    origin_id TEXT NOT NULL CHECK(length(origin_id)=64 AND origin_id NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    inventory_format INTEGER NOT NULL CHECK(inventory_format IN (2,3)),
    schema_version INTEGER NOT NULL CHECK(schema_version BETWEEN 4 AND 9),
    core_id TEXT CHECK(core_id IS NULL OR length(core_id)=36),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    history_run_id TEXT REFERENCES cutover_runs(run_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK((schema_version<6 AND core_id IS NULL) OR (schema_version>=6 AND core_id IS NOT NULL)),
    CHECK(history_run_id IS NULL OR schema_version=9)
) STRICT;
CREATE TRIGGER cutover_origins_immutable BEFORE UPDATE ON cutover_origins BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_origins_required BEFORE DELETE ON cutover_origins BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

CREATE TABLE cutover_inputs (
    run_id TEXT NOT NULL CHECK(length(run_id)=36),
    source_id TEXT NOT NULL CHECK(length(source_id)=36),
    origin_id TEXT NOT NULL CHECK(length(origin_id)=64 AND origin_id NOT GLOB '*[^0-9a-f]*'),
    alias_source_id TEXT,
    file_manifest TEXT NOT NULL CHECK(length(CAST(file_manifest AS BLOB)) BETWEEN 1 AND 2048),
    PRIMARY KEY(run_id,source_id),
    FOREIGN KEY(run_id) REFERENCES cutover_runs(run_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(origin_id) REFERENCES cutover_origins(origin_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(run_id,alias_source_id) REFERENCES cutover_inputs(run_id,source_id) DEFERRABLE INITIALLY DEFERRED,
    CHECK(alias_source_id IS NULL OR alias_source_id<>source_id)
) STRICT;
CREATE TRIGGER cutover_inputs_immutable BEFORE UPDATE ON cutover_inputs BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_inputs_required BEFORE DELETE ON cutover_inputs BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

CREATE TABLE cutover_receipts (
    origin_id TEXT NOT NULL CHECK(length(origin_id)=64 AND origin_id NOT GLOB '*[^0-9a-f]*'),
    table_name TEXT NOT NULL CHECK(table_name IN ('scopes','atoms','atom_tags','events','embedding_generations','atom_embeddings','atom_vec_rows','embedding_reindex_items','core_metadata','project_registry','policy_state','scope_registry','legacy_scope_bindings','atom_memberships','membership_events','authorization_config','authorization_events','object_guards')),
    local_key TEXT NOT NULL CHECK(length(CAST(local_key AS BLOB)) BETWEEN 1 AND 65536),
    encoding_version INTEGER NOT NULL CHECK(encoding_version=2),
    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 65536),
    PRIMARY KEY(origin_id,table_name,local_key),
    FOREIGN KEY(origin_id) REFERENCES cutover_origins(origin_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER cutover_receipts_immutable BEFORE UPDATE ON cutover_receipts BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_receipts_required BEFORE DELETE ON cutover_receipts BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

CREATE TABLE cutover_decisions (
    run_id TEXT NOT NULL CHECK(length(run_id)=36),
    source_id TEXT NOT NULL CHECK(length(source_id)=36),
    kind TEXT NOT NULL CHECK(kind IN ('scope','object','event','generation','adoption','deny_disposition')),
    local_key TEXT NOT NULL CHECK(length(CAST(local_key AS BLOB)) BETWEEN 1 AND 65536),
    source_revision INTEGER CHECK(source_revision IS NULL OR source_revision>0),
    target_key TEXT NOT NULL CHECK(length(CAST(target_key AS BLOB))<=65536),
    target_revision INTEGER CHECK(target_revision IS NULL OR target_revision>0),
    encoding_version INTEGER NOT NULL CHECK(encoding_version=1),
    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 65536),
    PRIMARY KEY(run_id,source_id,kind,local_key),
    FOREIGN KEY(run_id,source_id) REFERENCES cutover_inputs(run_id,source_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER cutover_decisions_immutable BEFORE UPDATE ON cutover_decisions BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_decisions_required BEFORE DELETE ON cutover_decisions BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

CREATE TABLE cutover_commits (
    run_id TEXT NOT NULL CHECK(length(run_id)=36),
    sequence INTEGER NOT NULL CHECK(sequence>0),
    kind TEXT NOT NULL CHECK(kind IN ('checkpoint','evidence_seal','apply_seal')),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    committed_at INTEGER NOT NULL,
    PRIMARY KEY(run_id,sequence),
    FOREIGN KEY(run_id) REFERENCES cutover_runs(run_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER cutover_commits_immutable BEFORE UPDATE ON cutover_commits BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_commits_required BEFORE DELETE ON cutover_commits BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;

