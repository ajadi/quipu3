-- TASK-105 S3c. Canonical parents/revisions survive atom, event and index cleanup.
CREATE VIEW erasure_atom_copies(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision) AS
WITH current_atoms AS (SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,a.rowid
    FROM erasure_objects o JOIN atoms a ON o.object_kind='atom' AND a.id=o.object_id AND a.revision=o.object_revision)
SELECT receipt_id,object_kind,object_id,object_revision,'atom',object_id,object_revision FROM current_atoms
UNION ALL SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'atom_event',e.id,e.atom_revision
    FROM erasure_objects o JOIN events e ON o.object_kind='atom_event' AND e.id=o.object_id AND e.atom_revision=o.object_revision
UNION ALL SELECT a.receipt_id,a.object_kind,a.object_id,a.object_revision,'atom_profile',p.atom_id,a.object_revision
    FROM current_atoms a JOIN atom_value_profiles p ON p.atom_id=a.object_id
UNION ALL SELECT a.receipt_id,a.object_kind,a.object_id,a.object_revision,'atom_tag',t.atom_id,t.rowid
    FROM current_atoms a JOIN atom_tags t ON t.atom_id=a.object_id
UNION ALL SELECT a.receipt_id,a.object_kind,a.object_id,a.object_revision,'atom_embedding',v.atom_id,v.generation_id
    FROM current_atoms a JOIN atom_embeddings v ON v.atom_id=a.object_id
UNION ALL SELECT a.receipt_id,a.object_kind,a.object_id,a.object_revision,'atom_vec',v.atom_id,v.generation_id
    FROM current_atoms a JOIN atom_vec_rows v ON v.atom_id=a.object_id
UNION ALL SELECT receipt_id,object_kind,object_id,object_revision,'atom_fts',object_id,object_revision FROM current_atoms
UNION ALL SELECT receipt_id,object_kind,object_id,object_revision,'atom_legacy_fts',object_id,object_revision FROM current_atoms;

CREATE TABLE erasure_atom_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('atom','atom_event')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('atom','atom_event','atom_profile','atom_tag','atom_embedding','atom_vec','atom_fts','atom_legacy_fts')),
    copy_id TEXT NOT NULL CHECK(length(copy_id) BETWEEN 1 AND 256),
    copy_revision INTEGER NOT NULL CHECK(copy_revision>0),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 131072),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision) REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_atom_redaction_insert BEFORE INSERT ON erasure_atom_redactions
WHEN EXISTS(SELECT 1 FROM erasure_atom_redactions WHERE copy_kind=new.copy_kind AND copy_id=new.copy_id AND copy_revision=new.copy_revision) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT EXISTS(SELECT 1 FROM erasure_atom_copies c WHERE c.receipt_id=new.receipt_id AND c.object_kind=new.object_kind
        AND c.object_id=new.object_id AND c.object_revision=new.object_revision AND c.copy_kind=new.copy_kind
        AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision) OR NOT (
    new.copy_kind='atom' AND EXISTS(SELECT 1 FROM atoms WHERE id=new.copy_id AND revision=new.copy_revision
        AND length(CAST(content AS BLOB))+length(CAST(provenance AS BLOB))=new.payload_bytes) OR
    new.copy_kind='atom_event' AND EXISTS(SELECT 1 FROM events WHERE id=new.copy_id AND atom_revision=new.copy_revision AND length(CAST(payload AS BLOB))=new.payload_bytes) OR
    new.copy_kind='atom_profile' AND EXISTS(SELECT 1 FROM atom_value_profiles WHERE atom_id=new.copy_id AND length(CAST(profile AS BLOB))=new.payload_bytes) OR
    new.copy_kind='atom_tag' AND EXISTS(SELECT 1 FROM atom_tags WHERE rowid=new.copy_revision AND atom_id=new.copy_id AND length(CAST(tag AS BLOB))=new.payload_bytes) OR
    new.copy_kind='atom_embedding' AND EXISTS(SELECT 1 FROM atom_embeddings WHERE atom_id=new.copy_id AND generation_id=new.copy_revision AND length(vector)=new.payload_bytes) OR
    new.copy_kind='atom_vec' AND EXISTS(SELECT 1 FROM embedding_generations WHERE id=new.copy_revision AND new.payload_bytes IN (0,dimensions*4)) OR
    new.copy_kind IN ('atom_fts','atom_legacy_fts') AND EXISTS(SELECT 1 FROM atoms a WHERE id=new.copy_id AND new.payload_bytes=CASE
        WHEN new.copy_kind='atom_fts' AND EXISTS(SELECT 1 FROM atom_fts_docsize f WHERE f.id=a.rowid) OR
        new.copy_kind='atom_legacy_fts' AND EXISTS(SELECT 1 FROM legacy_atom_fts_docsize f WHERE f.id=a.rowid)
        THEN length(CAST(a.content_folded AS BLOB)) ELSE 0 END))
BEGIN SELECT RAISE(ABORT,'atom redaction requires a sealed matching copy'); END;
CREATE TRIGGER erasure_atom_redaction_immutable BEFORE UPDATE ON erasure_atom_redactions
BEGIN SELECT RAISE(ABORT,'atom redaction markers are immutable'); END;
CREATE TRIGGER erasure_atom_redaction_required BEFORE DELETE ON erasure_atom_redactions
BEGIN SELECT RAISE(ABORT,'atom redaction markers are retained'); END;

-- Tombstoned parents cannot change identity or metadata, or regain payload.
CREATE TRIGGER erased_atom_insert BEFORE INSERT ON atoms WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=new.id)
BEGIN SELECT RAISE(ABORT,'erased atom cannot be replaced'); END;
CREATE TRIGGER erased_atom_delete BEFORE DELETE ON atoms WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=old.id)
BEGIN SELECT RAISE(ABORT,'erased atom parent is retained'); END;
CREATE TRIGGER erased_atom_update BEFORE UPDATE ON atoms WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id IN (old.id,new.id)) AND NOT (
    new.rowid=old.rowid AND new.id=old.id AND new.scope_key=old.scope_key AND new.session_id=old.session_id AND new.memory_class=old.memory_class AND
    new.kind=old.kind AND new.created_at=old.created_at AND new.updated_at=old.updated_at AND new.valid_from IS old.valid_from AND new.valid_until IS old.valid_until AND
    new.confidence IS old.confidence AND new.importance=old.importance AND new.access_count=old.access_count AND new.last_accessed IS old.last_accessed AND
    new.status=old.status AND new.revision=old.revision AND new.authorization_model=old.authorization_model AND EXISTS(
        SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom' AND m.copy_id=old.id AND m.copy_revision=old.revision
        AND new.content=m.marker AND new.provenance=m.marker) AND
    (SELECT count(*) FROM erasure_atom_redactions WHERE copy_id=old.id AND copy_revision=old.revision AND copy_kind IN ('atom_fts','atom_legacy_fts'))=2)
BEGIN SELECT RAISE(ABORT,'erased atom requires an exact payload redaction'); END;
CREATE TRIGGER erased_event_insert BEFORE INSERT ON events WHEN EXISTS(SELECT 1 FROM erasure_objects o WHERE
    o.object_kind='atom' AND o.object_id=new.atom_id OR o.object_kind='atom_event' AND o.object_id=new.id)
BEGIN SELECT RAISE(ABORT,'erased event cannot be replaced'); END;
CREATE TRIGGER erased_event_delete BEFORE DELETE ON events WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom_event' AND object_id=old.id)
BEGIN SELECT RAISE(ABORT,'erased event parent is retained'); END;
CREATE TRIGGER erased_event_update BEFORE UPDATE ON events WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE
    object_kind='atom_event' AND object_id IN (old.id,new.id) OR object_kind='atom' AND object_id IN (old.atom_id,new.atom_id)) AND NOT (
    new.rowid=old.rowid AND new.id=old.id AND new.command_id=old.command_id AND new.scope_key=old.scope_key AND new.atom_id=old.atom_id AND
    new.atom_revision=old.atom_revision AND new.kind=old.kind AND new.occurred_at=old.occurred_at AND new.payload_version=old.payload_version AND EXISTS(
        SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_event' AND m.copy_id=old.id AND m.copy_revision=old.atom_revision AND new.payload=m.marker))
BEGIN SELECT RAISE(ABORT,'erased event requires an exact payload redaction'); END;

-- History guards retain their original applicability; only exact sealed payload
-- replacement may pass. All event IDs, rowids, revisions and headers are fixed.
DROP TRIGGER supersession_capture_event_update;
CREATE TRIGGER supersession_capture_event_update BEFORE UPDATE ON events WHEN (EXISTS(
    SELECT 1 FROM supersession_history_captures c WHERE old.id IN (c.old_event,c.new_event,c.relation_event)) OR EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_captures c ON e.id IN (c.old_event,c.new_event,c.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision)) AND NOT (
    new.rowid=old.rowid AND new.id=old.id AND new.command_id=old.command_id AND new.scope_key=old.scope_key AND new.atom_id=old.atom_id AND
    new.atom_revision=old.atom_revision AND new.kind=old.kind AND new.occurred_at=old.occurred_at AND new.payload_version=old.payload_version AND EXISTS(
        SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_event' AND m.copy_id=old.id AND m.copy_revision=old.atom_revision AND new.payload=m.marker))
BEGIN SELECT RAISE(ABORT,'captured supersession event is immutable'); END;
DROP TRIGGER supersession_history_event_update;
CREATE TRIGGER supersession_history_event_update BEFORE UPDATE ON events WHEN (EXISTS(
    SELECT 1 FROM supersession_history_record_sets r WHERE old.id IN (r.old_event,r.new_event,r.relation_event)) OR EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_record_sets r ON e.id IN (r.old_event,r.new_event,r.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision)) AND NOT (
    new.rowid=old.rowid AND new.id=old.id AND new.command_id=old.command_id AND new.scope_key=old.scope_key AND new.atom_id=old.atom_id AND
    new.atom_revision=old.atom_revision AND new.kind=old.kind AND new.occurred_at=old.occurred_at AND new.payload_version=old.payload_version AND EXISTS(
        SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_event' AND m.copy_id=old.id AND m.copy_revision=old.atom_revision AND new.payload=m.marker))
BEGIN SELECT RAISE(ABORT,'supersession history event is immutable'); END;

CREATE TRIGGER erased_profile_insert BEFORE INSERT ON atom_value_profiles WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=new.atom_id)
BEGIN SELECT RAISE(ABORT,'erased profile cannot be replaced'); END;
CREATE TRIGGER erased_profile_delete BEFORE DELETE ON atom_value_profiles WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=old.atom_id)
BEGIN SELECT RAISE(ABORT,'erased profile parent is retained'); END;
CREATE TRIGGER erased_profile_update BEFORE UPDATE ON atom_value_profiles WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id IN (old.atom_id,new.atom_id)) AND NOT (
    new.rowid=old.rowid AND new.atom_id=old.atom_id AND EXISTS(SELECT 1 FROM erasure_atom_redactions m
    WHERE m.copy_kind='atom_profile' AND m.copy_id=old.atom_id AND new.profile=m.marker))
BEGIN SELECT RAISE(ABORT,'erased profile requires an exact payload redaction'); END;
CREATE TRIGGER erased_embedding_insert BEFORE INSERT ON atom_embeddings WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=new.atom_id)
BEGIN SELECT RAISE(ABORT,'erased embedding cannot be replaced'); END;
CREATE TRIGGER erased_embedding_delete BEFORE DELETE ON atom_embeddings WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=old.atom_id)
BEGIN SELECT RAISE(ABORT,'erased embedding parent is retained'); END;
CREATE TRIGGER erased_embedding_update BEFORE UPDATE ON atom_embeddings WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id IN (old.atom_id,new.atom_id)) AND NOT (
    new.rowid=old.rowid AND new.atom_id=old.atom_id AND new.generation_id=old.generation_id AND new.created_at=old.created_at AND EXISTS(
    SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_embedding' AND m.copy_id=old.atom_id AND m.copy_revision=old.generation_id
    AND new.vector=zeroblob(m.payload_bytes)))
BEGIN SELECT RAISE(ABORT,'erased embedding requires an exact payload redaction'); END;
CREATE TRIGGER erased_tag_insert BEFORE INSERT ON atom_tags WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=new.atom_id)
BEGIN SELECT RAISE(ABORT,'erased tag cannot be replaced'); END;
CREATE TRIGGER erased_tag_update BEFORE UPDATE ON atom_tags WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id IN (old.atom_id,new.atom_id))
BEGIN SELECT RAISE(ABORT,'erased tag cannot be changed'); END;
CREATE TRIGGER erased_tag_delete BEFORE DELETE ON atom_tags WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=old.atom_id) AND NOT EXISTS(
    SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_tag' AND m.copy_id=old.atom_id AND m.copy_revision=old.rowid)
BEGIN SELECT RAISE(ABORT,'erased tag requires a matching deletion seal'); END;
CREATE TRIGGER erased_vec_mapping_insert BEFORE INSERT ON atom_vec_rows WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=new.atom_id)
BEGIN SELECT RAISE(ABORT,'erased vector mapping cannot be replaced'); END;
CREATE TRIGGER erased_vec_mapping_update BEFORE UPDATE ON atom_vec_rows WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id IN (old.atom_id,new.atom_id))
BEGIN SELECT RAISE(ABORT,'erased vector mapping is immutable'); END;
CREATE TRIGGER erased_vec_mapping_delete BEFORE DELETE ON atom_vec_rows WHEN EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=old.atom_id)
BEGIN SELECT RAISE(ABORT,'erased vector mapping is retained'); END;

DROP TRIGGER atoms_fts_update;
CREATE TRIGGER atoms_fts_update AFTER UPDATE OF content ON atoms WHEN NOT EXISTS(
    SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_fts' AND m.copy_id=old.id AND m.copy_revision=old.revision) BEGIN
    INSERT INTO atom_fts(atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
    INSERT INTO atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
DROP TRIGGER legacy_atoms_fts_update;
CREATE TRIGGER legacy_atoms_fts_update AFTER UPDATE OF content ON atoms WHEN new.authorization_model='legacy' AND NOT EXISTS(
    SELECT 1 FROM erasure_atom_redactions m WHERE m.copy_kind='atom_legacy_fts' AND m.copy_id=old.id AND m.copy_revision=old.revision) BEGIN
    INSERT INTO legacy_atom_fts(legacy_atom_fts,rowid,content_folded) VALUES('delete',old.rowid,old.content_folded);
    INSERT INTO legacy_atom_fts(rowid,content_folded) VALUES(new.rowid,new.content_folded);
END;
