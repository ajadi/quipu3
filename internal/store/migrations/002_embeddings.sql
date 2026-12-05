CREATE TABLE embedding_generations (
    id INTEGER PRIMARY KEY,
    model_id TEXT NOT NULL CHECK(length(model_id)>0),
    model_revision TEXT NOT NULL,
    dimensions INTEGER NOT NULL CHECK(dimensions>0 AND dimensions<=8192),
    adapter_version TEXT NOT NULL CHECK(length(adapter_version)>0),
    preparation TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('building','active','retired')),
    created_at INTEGER NOT NULL,
    UNIQUE(model_id,model_revision,dimensions,adapter_version,preparation)
);
CREATE TABLE atom_embeddings (
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    generation_id INTEGER NOT NULL REFERENCES embedding_generations(id),
    vector BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(atom_id,generation_id)
);
CREATE INDEX atom_embeddings_generation ON atom_embeddings(generation_id);
