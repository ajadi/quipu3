-- TASK-102: retained bounded traversal inventory, not automatic rebuild acceptance.
CREATE TABLE knowledge_lineage_frontier (
 origin_id TEXT NOT NULL,
 origin_revision INTEGER NOT NULL CHECK(origin_revision BETWEEN 1 AND 1024),
 node_id TEXT NOT NULL REFERENCES knowledge_records(knowledge_id),
 cursor TEXT NOT NULL DEFAULT '',
 done INTEGER NOT NULL CHECK(done IN (0,1)),
 PRIMARY KEY(origin_id,origin_revision,node_id),
 FOREIGN KEY(origin_id,origin_revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE INDEX knowledge_lineage_pending ON knowledge_lineage_frontier(origin_id,origin_revision,done,node_id);
CREATE TRIGGER knowledge_lineage_frontier_capacity BEFORE INSERT ON knowledge_lineage_frontier
 WHEN NOT EXISTS(SELECT 1 FROM knowledge_lineage_frontier WHERE origin_id=new.origin_id AND origin_revision=new.origin_revision AND node_id=new.node_id)
 BEGIN SELECT CASE WHEN (SELECT count(*) FROM knowledge_lineage_frontier)>=10000 THEN RAISE(ABORT,'lineage frontier capacity unavailable') END; END;
CREATE TABLE knowledge_lineage_sweep_commands (
 principal TEXT NOT NULL,
 command_id TEXT NOT NULL,
 origin_id TEXT NOT NULL,
 origin_revision INTEGER NOT NULL CHECK(origin_revision BETWEEN 1 AND 1024),
 fingerprint TEXT NOT NULL,
 participant_count INTEGER NOT NULL CHECK(participant_count BETWEEN 0 AND 16),
 participants_hash TEXT NOT NULL,
 recorded_at INTEGER NOT NULL,
 PRIMARY KEY(principal,command_id),
 FOREIGN KEY(origin_id,origin_revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
CREATE TABLE knowledge_lineage_sweep_participants (
 principal TEXT NOT NULL,
 command_id TEXT NOT NULL,
 knowledge_id TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
 stale INTEGER NOT NULL CHECK(stale IN (0,1)),
 PRIMARY KEY(principal,command_id,knowledge_id),
 FOREIGN KEY(principal,command_id) REFERENCES knowledge_lineage_sweep_commands(principal,command_id),
 FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision)
) STRICT;
