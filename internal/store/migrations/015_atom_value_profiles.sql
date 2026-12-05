-- TASK-081: independent, versioned value evidence. Existing atoms retain
-- their numeric compatibility importance, but its source is not invented.
CREATE TABLE atom_value_profiles (
    atom_id TEXT PRIMARY KEY NOT NULL REFERENCES atoms(id) ON DELETE CASCADE,
    profile TEXT NOT NULL CHECK(json_valid(profile) AND length(profile) BETWEEN 1 AND 8192)
) STRICT;
INSERT INTO atom_value_profiles(atom_id,profile)
SELECT id,'{"version":1,"revision":1,"importance_origin":"legacy_unknown","authority":"legacy_unknown"}' FROM atoms;

-- Retain immutable cutover receipts while admitting receipts for the new
-- durable profile table. No other table references cutover_receipts.
CREATE TABLE cutover_receipts_v15 (
    origin_id TEXT NOT NULL CHECK(length(origin_id)=64 AND origin_id NOT GLOB '*[^0-9a-f]*'),
    table_name TEXT NOT NULL CHECK(table_name IN ('scopes','atoms','atom_value_profiles','atom_tags','events','embedding_generations','atom_embeddings','atom_vec_rows','embedding_reindex_items','core_metadata','project_registry','policy_state','scope_registry','legacy_scope_bindings','atom_memberships','membership_events','authorization_config','authorization_events','object_guards')),
    local_key TEXT NOT NULL CHECK(length(CAST(local_key AS BLOB)) BETWEEN 1 AND 65536),
    encoding_version INTEGER NOT NULL CHECK(encoding_version=2),
    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 65536),
    PRIMARY KEY(origin_id,table_name,local_key),
    FOREIGN KEY(origin_id) REFERENCES cutover_origins(origin_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
INSERT INTO cutover_receipts_v15(origin_id,table_name,local_key,encoding_version,payload_digest,payload)
SELECT origin_id,table_name,local_key,encoding_version,payload_digest,payload FROM cutover_receipts;
DROP TABLE cutover_receipts;
ALTER TABLE cutover_receipts_v15 RENAME TO cutover_receipts;
CREATE TRIGGER cutover_receipts_immutable BEFORE UPDATE ON cutover_receipts BEGIN
    SELECT RAISE(ABORT,'cutover evidence is immutable');
END;
CREATE TRIGGER cutover_receipts_required BEFORE DELETE ON cutover_receipts BEGIN
    SELECT RAISE(ABORT,'cutover evidence is historical');
END;
