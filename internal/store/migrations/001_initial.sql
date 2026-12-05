CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum TEXT NOT NULL
);
CREATE TABLE scopes (
    scope_key TEXT PRIMARY KEY NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('project','global')),
    project_id TEXT NOT NULL,
    CHECK((mode='global' AND project_id='' AND scope_key='global') OR
          (mode='project' AND length(project_id)>0 AND scope_key='project:' || project_id))
);
CREATE TABLE atoms (
    id TEXT PRIMARY KEY NOT NULL,
    scope_key TEXT NOT NULL REFERENCES scopes(scope_key),
    session_id TEXT NOT NULL DEFAULT '',
    memory_class TEXT NOT NULL CHECK(memory_class IN ('episodic','semantic','procedural')),
    kind TEXT NOT NULL CHECK(kind IN ('fact','preference','decision','instruction','observation','experience','problem','solution','task','artifact','skill','relationship')),
    content TEXT NOT NULL CHECK(length(content)>0 AND length(CAST(content AS BLOB))<=65536),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    valid_from INTEGER,
    valid_until INTEGER,
    confidence REAL CHECK(confidence>=0 AND confidence<=1),
    importance REAL NOT NULL CHECK(importance>=0 AND importance<=1),
    provenance TEXT NOT NULL CHECK(json_valid(provenance)),
    access_count INTEGER NOT NULL DEFAULT 0 CHECK(access_count>=0),
    last_accessed INTEGER,
    status TEXT NOT NULL CHECK(status IN ('active','superseded','merged','invalidated','expired')),
    revision INTEGER NOT NULL CHECK(revision>0),
    UNIQUE(id,scope_key),
    CHECK(valid_from IS NULL OR valid_until IS NULL OR valid_from<valid_until)
);
CREATE INDEX atoms_scope ON atoms(scope_key,status,created_at,id);
CREATE INDEX atoms_session ON atoms(scope_key,session_id);
CREATE TABLE atom_tags (
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    tag TEXT NOT NULL CHECK(length(tag)>0),
    PRIMARY KEY(atom_id,tag)
);
CREATE TABLE events (
    id TEXT PRIMARY KEY NOT NULL,
    command_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    atom_id TEXT NOT NULL,
    atom_revision INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('created','updated','superseded','contradicted','merged','invalidated','expired')),
    occurred_at INTEGER NOT NULL,
    payload_version INTEGER NOT NULL CHECK(payload_version=1),
    payload TEXT NOT NULL CHECK(json_valid(payload)),
    UNIQUE(atom_id,atom_revision),
    FOREIGN KEY(atom_id,scope_key) REFERENCES atoms(id,scope_key)
);
CREATE INDEX events_scope ON events(scope_key,occurred_at,id);
CREATE VIRTUAL TABLE atom_fts USING fts5(content,content='atoms',content_rowid='rowid');
CREATE TRIGGER atoms_fts_insert AFTER INSERT ON atoms BEGIN
    INSERT INTO atom_fts(rowid,content) VALUES(new.rowid,new.content);
END;
CREATE TRIGGER atoms_fts_update AFTER UPDATE OF content ON atoms BEGIN
    INSERT INTO atom_fts(atom_fts,rowid,content) VALUES('delete',old.rowid,old.content);
    INSERT INTO atom_fts(rowid,content) VALUES(new.rowid,new.content);
END;
CREATE TRIGGER atoms_fts_delete AFTER DELETE ON atoms BEGIN
    INSERT INTO atom_fts(atom_fts,rowid,content) VALUES('delete',old.rowid,old.content);
END;
