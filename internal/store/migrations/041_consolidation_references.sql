-- Immutable source projections retain every request group, including old
-- pending/unchanged selections whose mutable group heads have since moved.
CREATE VIEW consolidation_reference_values AS
SELECT 'plan' AS copy_kind, p.principal, p.consolidation_id AS copy_id,
    (SELECT json_group_array(json_object('group_id',group_id,'kind',kind,'id',id,'version',version))
     FROM (SELECT json_extract(g.value,'$.group_id') AS group_id,
         json_extract(s.value,'$.kind') AS kind,json_extract(s.value,'$.id') AS id,
         json_extract(s.value,'$.version') AS version
         FROM json_each(p.request,'$.groups') g,json_each(g.value,'$.sources') s
         ORDER BY group_id,kind,id,version)) AS source_refs
FROM consolidation_plans p
UNION ALL
SELECT 'selection', p.principal, p.selection_id,
    (SELECT json_group_array(json_object('group_id',group_id,'kind',kind,'id',id,'version',version))
     FROM (SELECT json_extract(g.value,'$.group_id') AS group_id,
         json_extract(s.value,'$.kind') AS kind,json_extract(s.value,'$.id') AS id,
         json_extract(s.value,'$.version') AS version
         FROM json_each(p.request,'$.groups') g,json_each(g.value,'$.sources') s
         ORDER BY group_id,kind,id,version))
FROM consolidation_selections p;

CREATE TABLE consolidation_reference_sets (
    copy_kind TEXT NOT NULL CHECK(copy_kind IN ('plan','selection')),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 128),
    copy_id TEXT NOT NULL CHECK(length(copy_id) BETWEEN 1 AND 128),
    source_refs TEXT NOT NULL CHECK(length(source_refs)<=131072 AND json_valid(source_refs)
        AND json_type(source_refs)='array' AND json_array_length(source_refs) BETWEEN 1 AND 512),
    PRIMARY KEY(copy_kind,principal,copy_id)
) STRICT;
CREATE TRIGGER consolidation_reference_set_insert_only BEFORE INSERT ON consolidation_reference_sets
WHEN EXISTS(SELECT 1 FROM consolidation_reference_sets WHERE copy_kind=new.copy_kind
    AND principal=new.principal AND copy_id=new.copy_id)
    OR NOT EXISTS(SELECT 1 FROM consolidation_reference_values WHERE copy_kind=new.copy_kind
        AND principal=new.principal AND copy_id=new.copy_id AND source_refs IS new.source_refs)
BEGIN SELECT RAISE(ABORT,'consolidation reference set is unbound'); END;
CREATE TRIGGER consolidation_reference_set_immutable BEFORE UPDATE ON consolidation_reference_sets
BEGIN SELECT RAISE(ABORT,'consolidation reference set is immutable'); END;
CREATE TRIGGER consolidation_reference_set_retained BEFORE DELETE ON consolidation_reference_sets
BEGIN SELECT RAISE(ABORT,'consolidation reference set is retained'); END;

CREATE TABLE consolidation_references (
    copy_kind TEXT NOT NULL,
    principal TEXT NOT NULL,
    copy_id TEXT NOT NULL,
    group_id TEXT NOT NULL CHECK(length(group_id) BETWEEN 1 AND 128),
    source_kind TEXT NOT NULL CHECK(source_kind IN ('evidence','assertion')),
    source_id TEXT NOT NULL CHECK(length(source_id)=36),
    source_version INTEGER NOT NULL CHECK((source_kind='evidence' AND source_version=1)
        OR (source_kind='assertion' AND source_version BETWEEN 1 AND 1024)),
    PRIMARY KEY(copy_kind,principal,copy_id,group_id,source_kind,source_id),
    FOREIGN KEY(copy_kind,principal,copy_id) REFERENCES consolidation_reference_sets(copy_kind,principal,copy_id)
) STRICT;
CREATE INDEX consolidation_reference_target
    ON consolidation_references(source_kind,source_id,source_version,copy_kind,principal,copy_id);
CREATE TRIGGER consolidation_reference_insert_only BEFORE INSERT ON consolidation_references
WHEN EXISTS(SELECT 1 FROM consolidation_references WHERE copy_kind=new.copy_kind
    AND principal=new.principal AND copy_id=new.copy_id AND group_id=new.group_id
    AND source_kind=new.source_kind AND source_id=new.source_id)
    OR NOT EXISTS(SELECT 1 FROM consolidation_reference_sets p,json_each(p.source_refs) r
        WHERE p.copy_kind=new.copy_kind AND p.principal=new.principal AND p.copy_id=new.copy_id
        AND json_extract(r.value,'$.group_id') IS new.group_id
        AND json_extract(r.value,'$.kind') IS new.source_kind
        AND json_extract(r.value,'$.id') IS new.source_id
        AND json_extract(r.value,'$.version') IS new.source_version)
BEGIN SELECT RAISE(ABORT,'consolidation reference is unbound'); END;
CREATE TRIGGER consolidation_reference_immutable BEFORE UPDATE ON consolidation_references
BEGIN SELECT RAISE(ABORT,'consolidation reference is immutable'); END;
CREATE TRIGGER consolidation_reference_retained BEFORE DELETE ON consolidation_references
BEGIN SELECT RAISE(ABORT,'consolidation reference is retained'); END;
CREATE TRIGGER consolidation_reference_set_publish AFTER INSERT ON consolidation_reference_sets
BEGIN
    INSERT INTO consolidation_references
    SELECT new.copy_kind,new.principal,new.copy_id,json_extract(r.value,'$.group_id'),
        json_extract(r.value,'$.kind'),json_extract(r.value,'$.id'),json_extract(r.value,'$.version')
    FROM json_each(new.source_refs) r;
END;

INSERT INTO consolidation_reference_sets SELECT * FROM consolidation_reference_values;

CREATE TRIGGER consolidation_plan_reference_publish AFTER INSERT ON consolidation_plans
BEGIN
    INSERT INTO consolidation_reference_sets
    SELECT copy_kind,principal,copy_id,source_refs FROM consolidation_reference_values
    WHERE copy_kind='plan' AND principal=new.principal AND copy_id=new.consolidation_id;
END;
CREATE TRIGGER consolidation_selection_reference_publish AFTER INSERT ON consolidation_selections
BEGIN
    INSERT INTO consolidation_reference_sets
    SELECT copy_kind,principal,copy_id,source_refs FROM consolidation_reference_values
    WHERE copy_kind='selection' AND principal=new.principal AND copy_id=new.selection_id;
END;
