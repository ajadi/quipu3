CREATE TABLE atom_vec_rows (
    vec_rowid INTEGER PRIMARY KEY,
    generation_id INTEGER NOT NULL REFERENCES embedding_generations(id),
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    UNIQUE(generation_id,atom_id)
);
-- The UNIQUE index is on (generation_id,atom_id) and cannot serve a lookup by atom
-- alone, so the foreign key child column gets its own index: every atom delete checks
-- this table, and the M4 delete path removes its rows by atom_id.
CREATE INDEX atom_vec_rows_atom ON atom_vec_rows(atom_id);
INSERT INTO atom_vec_rows(generation_id,atom_id)
    SELECT generation_id,atom_id FROM atom_embeddings ORDER BY generation_id,atom_id;
-- vec_index_version is the layout version of the per-generation atom_vec_<id> index.
-- Generations that exist at this point were built by schema v2 against the implicit
-- atoms.rowid, so they stay at 0 (stale) until the code rebuilds them from
-- atom_embeddings under the mapping above; new generations register at the current
-- layout version. The index tables themselves cannot be rebuilt here because their
-- dimension, and therefore their definition, is only known at runtime.
ALTER TABLE embedding_generations ADD COLUMN vec_index_version INTEGER NOT NULL DEFAULT 0;
