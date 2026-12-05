-- Identity-only applicability journal. No environment descriptions, source
-- content, credentials or procedure bodies are retained here.
CREATE TABLE procedure_environment_commands (
 principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 256),
 command_id TEXT NOT NULL,
 project TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
 recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
 PRIMARY KEY(principal,command_id), UNIQUE(project,revision),
 FOREIGN KEY(project) REFERENCES procedure_environment_heads(project) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE procedure_environment_heads (
 project TEXT PRIMARY KEY,
 revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 FOREIGN KEY(project,revision) REFERENCES procedure_environment_commands(project,revision) DEFERRABLE INITIALLY DEFERRED
);
CREATE TRIGGER procedure_environment_command_append BEFORE INSERT ON procedure_environment_commands BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM procedure_environment_commands WHERE principal=new.principal AND command_id=new.command_id)
 OR new.revision<>coalesce((SELECT revision FROM procedure_environment_heads WHERE project=new.project),0)+1
 OR new.revision<>(SELECT count(*)+1 FROM procedure_environment_commands WHERE project=new.project)
 OR new.recorded_at<coalesce((SELECT max(recorded_at) FROM procedure_environment_commands WHERE project=new.project),0)
 THEN RAISE(ABORT,'environment command must append to the current head') END;
END;
CREATE TRIGGER procedure_environment_command_immutable BEFORE UPDATE ON procedure_environment_commands BEGIN SELECT RAISE(ABORT,'environment history is immutable'); END;
CREATE TRIGGER procedure_environment_command_retained BEFORE DELETE ON procedure_environment_commands BEGIN SELECT RAISE(ABORT,'environment history is retained'); END;
CREATE TRIGGER procedure_environment_head_insert BEFORE INSERT ON procedure_environment_heads BEGIN
 SELECT CASE WHEN new.revision<>1 OR EXISTS(SELECT 1 FROM procedure_environment_heads WHERE project=new.project)
 OR (SELECT count(*) FROM procedure_environment_commands WHERE project=new.project)<>new.revision
 OR NOT EXISTS(SELECT 1 FROM procedure_environment_commands WHERE project=new.project AND revision=new.revision)
 THEN RAISE(ABORT,'environment initial head requires its command') END;
END;
CREATE TRIGGER procedure_environment_head_update BEFORE UPDATE ON procedure_environment_heads BEGIN
 SELECT CASE WHEN new.project<>old.project OR new.revision<>old.revision+1
 OR (SELECT count(*) FROM procedure_environment_commands WHERE project=new.project)<>new.revision
 OR NOT EXISTS(SELECT 1 FROM procedure_environment_commands WHERE project=new.project AND revision=new.revision)
 THEN RAISE(ABORT,'environment head requires its next command') END;
END;
CREATE TRIGGER procedure_environment_head_retained BEFORE DELETE ON procedure_environment_heads BEGIN SELECT RAISE(ABORT,'environment head is retained'); END;
CREATE TRIGGER procedure_environment_insert_epoch AFTER INSERT ON procedure_environment_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
CREATE TRIGGER procedure_environment_update_epoch AFTER UPDATE ON procedure_environment_heads BEGIN UPDATE policy_state SET epoch=epoch+1 WHERE singleton=1; END;
