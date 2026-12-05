-- TASK-105 S3h: metadata-only incremental FTS merge progress.
CREATE TABLE erasure_fts_scrubs (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('atom_fts','atom_legacy_fts')),
    merge_started INTEGER NOT NULL CHECK(merge_started IN (0,1)),
    merge_steps INTEGER NOT NULL CHECK(merge_steps>=0),
    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
    updated_at INTEGER NOT NULL CHECK(updated_at>0),
    PRIMARY KEY(receipt_id,copy_kind),
    CHECK(merge_started=1 OR merge_steps=0 AND complete=0),
    CHECK(merge_started=0 OR merge_steps>0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER erasure_fts_scrub_insert BEFORE INSERT ON erasure_fts_scrubs
WHEN EXISTS(SELECT 1 FROM erasure_fts_scrubs WHERE receipt_id=new.receipt_id AND copy_kind=new.copy_kind)
    OR new.merge_started!=0 OR new.merge_steps!=0 OR new.complete!=0
    OR NOT EXISTS(SELECT 1 FROM erasure_atom_copies c JOIN erasure_atom_redactions m
        ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
        JOIN erasure_receipts r ON r.receipt_id=c.receipt_id
        WHERE c.receipt_id=new.receipt_id AND c.copy_kind=new.copy_kind AND r.recorded_at<=new.updated_at)
BEGIN SELECT RAISE(ABORT,'FTS reclamation requires a sealed copy and initial cursor'); END;

CREATE TRIGGER erasure_fts_scrub_update BEFORE UPDATE ON erasure_fts_scrubs
WHEN old.complete=1 OR new.receipt_id IS NOT old.receipt_id OR new.copy_kind IS NOT old.copy_kind
    OR new.updated_at<old.updated_at OR new.merge_started<old.merge_started
    OR new.merge_started!=1 OR new.merge_steps!=old.merge_steps+1
BEGIN SELECT RAISE(ABORT,'FTS reclamation must advance without changing identity'); END;

CREATE TRIGGER erasure_fts_scrub_delete BEFORE DELETE ON erasure_fts_scrubs
BEGIN SELECT RAISE(ABORT,'FTS reclamation metadata is retained'); END;
