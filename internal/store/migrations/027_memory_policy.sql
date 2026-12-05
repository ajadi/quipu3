CREATE TABLE memory_ingest_bindings (
 receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES intake_events(receipt_id),
 principal TEXT NOT NULL,
 source_namespace TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 memberships TEXT NOT NULL CHECK(json_valid(memberships) AND json_type(memberships)='array' AND json_array_length(memberships) BETWEEN 1 AND 16),
 current_project TEXT NOT NULL,
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
 grants TEXT NOT NULL CHECK(json_valid(grants) AND json_type(grants)='object'),
 configuration_fingerprint TEXT NOT NULL,
 configuration_revision INTEGER NOT NULL CHECK(configuration_revision>0),
 admitted_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER memory_ingest_bindings_insert_only BEFORE INSERT ON memory_ingest_bindings WHEN EXISTS(SELECT 1 FROM memory_ingest_bindings WHERE receipt_id=new.receipt_id) BEGIN SELECT RAISE(ABORT,'immutable memory ingest binding'); END;
CREATE TRIGGER memory_ingest_bindings_no_update BEFORE UPDATE ON memory_ingest_bindings BEGIN SELECT RAISE(ABORT,'immutable memory ingest binding'); END;
CREATE TRIGGER memory_ingest_bindings_no_delete BEFORE DELETE ON memory_ingest_bindings BEGIN SELECT RAISE(ABORT,'retained memory ingest binding'); END;
CREATE TABLE memory_policy_effects (
 receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES memory_ingest_bindings(receipt_id),
 effect TEXT NOT NULL CHECK(json_valid(effect) AND json_type(effect)='object'),
 applied_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER memory_policy_effects_insert_only BEFORE INSERT ON memory_policy_effects WHEN EXISTS(SELECT 1 FROM memory_policy_effects WHERE receipt_id=new.receipt_id) BEGIN SELECT RAISE(ABORT,'immutable memory policy effect'); END;
CREATE TRIGGER memory_policy_effects_no_update BEFORE UPDATE ON memory_policy_effects BEGIN SELECT RAISE(ABORT,'immutable memory policy effect'); END;
CREATE TRIGGER memory_policy_effects_no_delete BEFORE DELETE ON memory_policy_effects BEGIN SELECT RAISE(ABORT,'retained memory policy effect'); END;
CREATE TABLE memory_policy_candidates (
 atom_id TEXT PRIMARY KEY NOT NULL REFERENCES atoms(id),
 receipt_id TEXT NOT NULL UNIQUE REFERENCES memory_ingest_bindings(receipt_id),
 candidate TEXT NOT NULL CHECK(json_valid(candidate) AND json_type(candidate)='object'),
 source_references TEXT NOT NULL CHECK(json_valid(source_references) AND json_type(source_references)='array')
) STRICT;
CREATE TRIGGER memory_policy_candidates_insert_only BEFORE INSERT ON memory_policy_candidates WHEN EXISTS(SELECT 1 FROM memory_policy_candidates WHERE atom_id=new.atom_id OR receipt_id=new.receipt_id) BEGIN SELECT RAISE(ABORT,'immutable memory policy candidate'); END;
CREATE TRIGGER memory_policy_candidates_no_update BEFORE UPDATE ON memory_policy_candidates BEGIN SELECT RAISE(ABORT,'immutable memory policy candidate'); END;
CREATE TRIGGER memory_policy_candidates_no_delete BEFORE DELETE ON memory_policy_candidates BEGIN SELECT RAISE(ABORT,'retained memory policy candidate'); END;
