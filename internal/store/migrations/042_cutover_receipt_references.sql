-- Derived ownership metadata is rebuilt from the immutable, validated native
-- receipt. Historical atom IDs deliberately have no FK to the current atoms.
-- These projections are not exported as native cutover evidence or activity.
CREATE VIEW cutover_receipt_reference_values AS
SELECT origin_id,table_name,local_key,payload_digest,
    CASE WHEN table_name IN ('atoms','events','atom_tags','atom_value_profiles',
        'atom_embeddings','atom_vec_rows','embedding_reindex_items',
        'atom_memberships','membership_events','object_guards') THEN
        json_array(json_object('id',json_extract(CAST(payload AS TEXT),
            CASE WHEN table_name='atoms' THEN '$.values.id.value' ELSE '$.values.atom_id.value' END),
            'revision',CASE table_name
                WHEN 'atoms' THEN CAST(json_extract(CAST(payload AS TEXT),'$.values.revision.value') AS INTEGER)
                WHEN 'events' THEN CAST(json_extract(CAST(payload AS TEXT),'$.values.atom_revision.value') AS INTEGER)
                WHEN 'embedding_reindex_items' THEN CAST(json_extract(CAST(payload AS TEXT),'$.values.source_revision.value') AS INTEGER)
                ELSE NULL END)) ELSE '[]' END AS source_refs
FROM cutover_receipts;

CREATE TABLE cutover_receipt_reference_sets (
    origin_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    local_key TEXT NOT NULL,
    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    source_refs TEXT NOT NULL CHECK(length(source_refs)<=256 AND json_valid(source_refs)
        AND json_type(source_refs)='array' AND json_array_length(source_refs) BETWEEN 0 AND 1),
    PRIMARY KEY(origin_id,table_name,local_key),
    FOREIGN KEY(origin_id,table_name,local_key) REFERENCES cutover_receipts(origin_id,table_name,local_key)
) STRICT;
CREATE TRIGGER cutover_receipt_reference_set_insert_only BEFORE INSERT ON cutover_receipt_reference_sets
WHEN EXISTS(SELECT 1 FROM cutover_receipt_reference_sets WHERE origin_id=new.origin_id
    AND table_name=new.table_name AND local_key=new.local_key)
    OR NOT EXISTS(SELECT 1 FROM cutover_receipt_reference_values WHERE origin_id=new.origin_id
        AND table_name=new.table_name AND local_key=new.local_key
        AND payload_digest IS new.payload_digest AND source_refs IS new.source_refs)
BEGIN SELECT RAISE(ABORT,'cutover reference set is unbound'); END;
CREATE TRIGGER cutover_receipt_reference_set_immutable BEFORE UPDATE ON cutover_receipt_reference_sets
BEGIN SELECT RAISE(ABORT,'cutover reference set is immutable'); END;
CREATE TRIGGER cutover_receipt_reference_set_retained BEFORE DELETE ON cutover_receipt_reference_sets
BEGIN SELECT RAISE(ABORT,'cutover reference set is retained'); END;

CREATE TABLE cutover_receipt_references (
    origin_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    local_key TEXT NOT NULL,
    source_atom_id TEXT NOT NULL CHECK(length(source_atom_id)=36),
    source_atom_revision INTEGER CHECK(source_atom_revision IS NULL OR source_atom_revision>0),
    PRIMARY KEY(origin_id,table_name,local_key),
    FOREIGN KEY(origin_id,table_name,local_key) REFERENCES cutover_receipt_reference_sets(origin_id,table_name,local_key)
) STRICT;
CREATE INDEX cutover_receipt_reference_owner
    ON cutover_receipt_references(origin_id,source_atom_id,table_name,local_key);
CREATE INDEX cutover_decision_target ON cutover_decisions(run_id,kind,target_key,source_id);
CREATE TRIGGER cutover_receipt_reference_insert_only BEFORE INSERT ON cutover_receipt_references
WHEN EXISTS(SELECT 1 FROM cutover_receipt_references WHERE origin_id=new.origin_id
    AND table_name=new.table_name AND local_key=new.local_key)
    OR NOT EXISTS(SELECT 1 FROM cutover_receipt_reference_sets p,json_each(p.source_refs) r
        WHERE p.origin_id=new.origin_id AND p.table_name=new.table_name AND p.local_key=new.local_key
        AND json_extract(r.value,'$.id') IS new.source_atom_id
        AND json_extract(r.value,'$.revision') IS new.source_atom_revision)
BEGIN SELECT RAISE(ABORT,'cutover receipt reference is unbound'); END;
CREATE TRIGGER cutover_receipt_reference_immutable BEFORE UPDATE ON cutover_receipt_references
BEGIN SELECT RAISE(ABORT,'cutover receipt reference is immutable'); END;
CREATE TRIGGER cutover_receipt_reference_retained BEFORE DELETE ON cutover_receipt_references
BEGIN SELECT RAISE(ABORT,'cutover receipt reference is retained'); END;
CREATE TRIGGER cutover_receipt_reference_set_publish AFTER INSERT ON cutover_receipt_reference_sets
BEGIN
    INSERT INTO cutover_receipt_references
    SELECT new.origin_id,new.table_name,new.local_key,json_extract(r.value,'$.id'),
        json_extract(r.value,'$.revision') FROM json_each(new.source_refs) r;
END;

INSERT INTO cutover_receipt_reference_sets SELECT * FROM cutover_receipt_reference_values;
CREATE TRIGGER cutover_receipt_reference_publish AFTER INSERT ON cutover_receipts
BEGIN
    INSERT INTO cutover_receipt_reference_sets
    SELECT * FROM cutover_receipt_reference_values
    WHERE origin_id=new.origin_id AND table_name=new.table_name AND local_key=new.local_key;
END;
