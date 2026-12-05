-- A building generation owns its durable reindex queue.  The queue stores only a
-- source identifier and revision: atom content remains in atoms, so this table cannot
-- become a second long-lived content store.
CREATE TABLE embedding_reindex_items (
    generation_id INTEGER NOT NULL REFERENCES embedding_generations(id) ON DELETE CASCADE,
    atom_id TEXT NOT NULL REFERENCES atoms(id) ON DELETE CASCADE,
    source_revision INTEGER NOT NULL CHECK(source_revision > 0),
    completed_at INTEGER,
    PRIMARY KEY(generation_id, atom_id)
);
-- The worker reads the smallest pending atom ID.  The index makes that restart order
-- explicit and keeps a large resumed generation from scanning completed items.
CREATE INDEX embedding_reindex_items_pending
    ON embedding_reindex_items(generation_id, completed_at, atom_id);
-- The lifecycle cannot safely recover from two competing builders or queries that
-- see two "active" contracts.  These partial indexes make both cardinality rules
-- durable instead of relying only on a process-local check.
CREATE UNIQUE INDEX embedding_generations_one_active
    ON embedding_generations(status) WHERE status = 'active';
CREATE UNIQUE INDEX embedding_generations_one_building
    ON embedding_generations(status) WHERE status = 'building';
