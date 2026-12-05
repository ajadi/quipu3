-- Derived exact native memberships. Not independent authority or enrollment.
CREATE TABLE erasure_basis_working_context_scope_headers (
 context_id TEXT PRIMARY KEY NOT NULL CHECK(length(CAST(context_id AS BLOB))=36),
 native_sha256 TEXT NOT NULL CHECK(length(native_sha256)=64 AND native_sha256 NOT GLOB '*[^0-9a-f]*'),
 member_count INTEGER NOT NULL CHECK(typeof(member_count)='integer' AND member_count BETWEEN 1 AND 16)
) STRICT;
CREATE TABLE erasure_basis_working_context_scope_refs (
 context_id TEXT NOT NULL CHECK(length(CAST(context_id AS BLOB))=36),
 ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 0 AND 15),
 scope_id TEXT NOT NULL CHECK(length(CAST(scope_id AS BLOB)) BETWEEN 1 AND 520),
 PRIMARY KEY(context_id,ordinal)
) STRICT;
CREATE INDEX erasure_basis_working_context_scope_reverse ON erasure_basis_working_context_scope_refs(scope_id,context_id,ordinal);
CREATE TABLE erasure_basis_working_context_scope_pending (context_id TEXT PRIMARY KEY NOT NULL) STRICT;
CREATE TABLE erasure_basis_working_context_scope_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), checked INTEGER NOT NULL CHECK(checked IN (0,1))) STRICT;
INSERT INTO erasure_basis_working_context_scope_state VALUES(1,0);
CREATE TRIGGER erasure_basis_working_context_scope_native_insert AFTER INSERT ON working_context_records BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_native_delete AFTER DELETE ON working_context_records BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_native_update AFTER UPDATE OF context_id,memberships ON working_context_records BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_headers_insert AFTER INSERT ON erasure_basis_working_context_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_headers_update AFTER UPDATE ON erasure_basis_working_context_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_headers_delete AFTER DELETE ON erasure_basis_working_context_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_refs_insert AFTER INSERT ON erasure_basis_working_context_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_refs_update AFTER UPDATE ON erasure_basis_working_context_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(NEW.context_id); END;
CREATE TRIGGER erasure_basis_working_context_scope_refs_delete AFTER DELETE ON erasure_basis_working_context_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_working_context_scope_pending VALUES(OLD.context_id); END;
CREATE TABLE erasure_basis_procedure_scope_headers (
 candidate_id TEXT PRIMARY KEY NOT NULL CHECK(length(CAST(candidate_id AS BLOB))=36),
 native_sha256 TEXT NOT NULL CHECK(length(native_sha256)=64 AND native_sha256 NOT GLOB '*[^0-9a-f]*'),
 member_count INTEGER NOT NULL CHECK(typeof(member_count)='integer' AND member_count BETWEEN 1 AND 16)
) STRICT;
CREATE TABLE erasure_basis_procedure_scope_refs (
 candidate_id TEXT NOT NULL CHECK(length(CAST(candidate_id AS BLOB))=36),
 ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 0 AND 15),
 scope_id TEXT NOT NULL CHECK(length(CAST(scope_id AS BLOB)) BETWEEN 1 AND 520),
 PRIMARY KEY(candidate_id,ordinal)
) STRICT;
CREATE INDEX erasure_basis_procedure_scope_reverse ON erasure_basis_procedure_scope_refs(scope_id,candidate_id,ordinal);
CREATE TABLE erasure_basis_procedure_scope_pending (candidate_id TEXT PRIMARY KEY NOT NULL) STRICT;
CREATE TABLE erasure_basis_procedure_scope_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), checked INTEGER NOT NULL CHECK(checked IN (0,1))) STRICT;
INSERT INTO erasure_basis_procedure_scope_state VALUES(1,0);
CREATE TRIGGER erasure_basis_procedure_scope_native_insert AFTER INSERT ON procedure_records BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_native_delete AFTER DELETE ON procedure_records BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_native_update AFTER UPDATE OF candidate_id,memberships ON procedure_records BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_headers_insert AFTER INSERT ON erasure_basis_procedure_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_headers_update AFTER UPDATE ON erasure_basis_procedure_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_headers_delete AFTER DELETE ON erasure_basis_procedure_scope_headers BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_refs_insert AFTER INSERT ON erasure_basis_procedure_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_refs_update AFTER UPDATE ON erasure_basis_procedure_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(NEW.candidate_id); END;
CREATE TRIGGER erasure_basis_procedure_scope_refs_delete AFTER DELETE ON erasure_basis_procedure_scope_refs BEGIN INSERT OR IGNORE INTO erasure_basis_procedure_scope_pending VALUES(OLD.candidate_id); END;
