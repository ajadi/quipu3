-- TASK-105 S3g: metadata-only cursors for physical invalid-slot reclamation.
CREATE TABLE erasure_vector_scrubs (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    generation_id INTEGER NOT NULL REFERENCES embedding_generations(id),
    end_chunk_id INTEGER NOT NULL CHECK(end_chunk_id>=0),
    cursor_chunk_id INTEGER NOT NULL CHECK(cursor_chunk_id BETWEEN 0 AND end_chunk_id),
    next_offset INTEGER NOT NULL CHECK(next_offset BETWEEN 0 AND 4096),
    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
    slots_removed INTEGER NOT NULL CHECK(slots_removed>=0),
    bytes_removed INTEGER NOT NULL CHECK(bytes_removed>=0),
    updated_at INTEGER NOT NULL CHECK(updated_at>0),
    PRIMARY KEY(receipt_id,generation_id),
    CHECK(cursor_chunk_id>0 OR next_offset=0),
    CHECK(complete=0 OR cursor_chunk_id=end_chunk_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER erasure_vector_scrub_insert BEFORE INSERT ON erasure_vector_scrubs
WHEN EXISTS(SELECT 1 FROM erasure_vector_scrubs WHERE receipt_id=new.receipt_id AND generation_id=new.generation_id)
    OR new.cursor_chunk_id!=0 OR new.next_offset!=0 OR new.complete!=0
    OR new.slots_removed!=0 OR new.bytes_removed!=0
    OR NOT EXISTS(SELECT 1 FROM erasure_atom_redactions m JOIN erasure_objects o
        ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision
        JOIN erasure_receipts r ON r.receipt_id=o.receipt_id
        WHERE o.receipt_id=new.receipt_id AND m.copy_kind='atom_vec'
        AND m.copy_revision=new.generation_id AND r.recorded_at<=new.updated_at)
BEGIN SELECT RAISE(ABORT,'vector reclamation requires a sealed copy and initial cursor'); END;

CREATE TRIGGER erasure_vector_scrub_update BEFORE UPDATE ON erasure_vector_scrubs
WHEN old.complete=1 OR new.receipt_id IS NOT old.receipt_id OR new.generation_id IS NOT old.generation_id
    OR new.end_chunk_id IS NOT old.end_chunk_id OR new.updated_at<old.updated_at
    OR new.cursor_chunk_id<old.cursor_chunk_id
    OR new.cursor_chunk_id=old.cursor_chunk_id AND new.next_offset<old.next_offset
    OR new.slots_removed<old.slots_removed OR new.bytes_removed<old.bytes_removed
BEGIN SELECT RAISE(ABORT,'vector reclamation cursor must advance without changing identity'); END;

CREATE TRIGGER erasure_vector_scrub_delete BEFORE DELETE ON erasure_vector_scrubs
BEGIN SELECT RAISE(ABORT,'vector reclamation metadata is retained'); END;
