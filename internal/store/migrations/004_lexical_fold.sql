-- Lexical fold for retrieval: U+0451/U+0401 (ё/Ё) fold to U+0435/U+0415 (е/Е).
-- FTS5 does not normalize its input and SQLite's precomposed-fold table is Latin-only,
-- so no tokenizer option folds ё; the fold therefore happens in the text that reaches
-- the index. atoms.content stays the user's bytes: the folded text is a VIRTUAL
-- generated column, stored nowhere, and atom_fts indexes that column. The expression
-- below is the single definition of the fold in the schema -- the external-content
-- 'rebuild' command reads it, and all three triggers pass new./old.content_folded, so a
-- rebuilt index and a trigger-maintained one cannot diverge. It is not a general NFD:
-- decomposition also collapses й into и and merges distinct Russian words.
DROP TRIGGER atoms_fts_insert;
DROP TRIGGER atoms_fts_update;
DROP TRIGGER atoms_fts_delete;
DROP TABLE atom_fts;
ALTER TABLE atoms ADD COLUMN content_folded TEXT GENERATED ALWAYS AS (replace(replace(content,'ё','е'),'Ё','Е')) VIRTUAL;
CREATE VIRTUAL TABLE atom_fts USING fts5(content_folded,content='atoms',content_rowid='rowid');
INSERT INTO atom_fts(atom_fts) VALUES('rebuild');
CREATE TRIGGER atoms_fts_insert AFTER INSERT ON atoms BEGIN
    INSERT INTO atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
CREATE TRIGGER atoms_fts_update AFTER UPDATE OF content ON atoms BEGIN
    INSERT INTO atom_fts(atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
    INSERT INTO atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
CREATE TRIGGER atoms_fts_delete AFTER DELETE ON atoms BEGIN
    INSERT INTO atom_fts(atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
END;
