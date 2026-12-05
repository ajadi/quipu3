-- TASK-102: exact versioned derivation parents, preserving existing bodies/roots.
CREATE TABLE knowledge_parent_edges (
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    parent_id TEXT NOT NULL CHECK(parent_id<>knowledge_id),
    parent_revision INTEGER NOT NULL CHECK(parent_revision BETWEEN 1 AND 1024),
    role TEXT NOT NULL CHECK(role IN ('substantive','reference_only','unknown')),
    PRIMARY KEY(knowledge_id,revision,parent_id),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision),
    FOREIGN KEY(parent_id,parent_revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE INDEX knowledge_children_by_parent ON knowledge_parent_edges(parent_id,parent_revision,knowledge_id,revision);
CREATE TABLE knowledge_parent_bindings (
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    parent_count INTEGER NOT NULL CHECK(parent_count BETWEEN 0 AND 16),
    parents_hash TEXT NOT NULL CHECK(length(parents_hash)=64 AND parents_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(knowledge_id,revision),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
-- SHA256("[]"): older versions have no invented parent or correction history.
INSERT INTO knowledge_parent_bindings
    SELECT knowledge_id,revision,0,'4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945' FROM knowledge_versions;
CREATE TRIGGER knowledge_parent_edge_insert BEFORE INSERT ON knowledge_parent_edges BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_parent_bindings WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        OR (SELECT count(*) FROM knowledge_parent_edges WHERE knowledge_id=new.knowledge_id AND revision=new.revision)>=16
        OR EXISTS(SELECT 1 FROM knowledge_heads WHERE knowledge_id=new.knowledge_id AND revision>=new.revision)
        THEN RAISE(ABORT,'derivation parents are frozen') END;
END;
CREATE TRIGGER knowledge_parent_edge_immutable BEFORE UPDATE ON knowledge_parent_edges BEGIN SELECT RAISE(ABORT,'derivation parents are immutable'); END;
CREATE TRIGGER knowledge_parent_edge_retained BEFORE DELETE ON knowledge_parent_edges BEGIN SELECT RAISE(ABORT,'derivation parent lineage is retained'); END;
CREATE TRIGGER knowledge_parent_binding_insert BEFORE INSERT ON knowledge_parent_bindings BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM knowledge_parent_bindings WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        OR new.parent_count<>(SELECT count(*) FROM knowledge_parent_edges WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'derivation parent binding differs') END;
END;
CREATE TRIGGER knowledge_parent_binding_immutable BEFORE UPDATE ON knowledge_parent_bindings BEGIN SELECT RAISE(ABORT,'derivation parent binding is immutable'); END;
CREATE TRIGGER knowledge_parent_binding_retained BEFORE DELETE ON knowledge_parent_bindings BEGIN SELECT RAISE(ABORT,'derivation parent binding is retained'); END;
CREATE TRIGGER knowledge_parent_head_insert BEFORE INSERT ON knowledge_heads BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_parent_bindings WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'derivation parent binding is required') END;
END;
CREATE TRIGGER knowledge_parent_head_update BEFORE UPDATE ON knowledge_heads BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM knowledge_parent_bindings WHERE knowledge_id=new.knowledge_id AND revision=new.revision)
        THEN RAISE(ABORT,'derivation parent binding is required') END;
END;
