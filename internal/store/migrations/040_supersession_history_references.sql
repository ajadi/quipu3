-- Materialize references already admitted with immutable history. Never rewrite
-- historical payloads. Future publication shares the parent's WritePolicy tx.
CREATE TABLE supersession_history_reference_validation (valid INTEGER CHECK(valid=1));
INSERT INTO supersession_history_reference_validation
SELECT CASE WHEN EXISTS(
    SELECT 1 FROM supersession_history_records
    WHERE json_extract(record,'$.field')='object'
    AND (json_extract(record,'$.stage') NOT IN ('before','result')
        OR json_extract(record,'$.value.object.id') IS NOT json_extract(record,'$.object_id')
        OR json_type(record,'$.value.object.revision') IS NOT 'integer'
        OR json_extract(record,'$.value.object.revision')<1)
) THEN 0 ELSE 1 END;
DROP TABLE supersession_history_reference_validation;

CREATE VIEW supersession_history_reference_values AS
    SELECT h.principal,h.command_id,json_extract(o.value,'$.id') AS atom_id,
        json_extract(o.value,'$.revision') AS revision
    FROM supersession_history_captures h,json_each(h.witness,'$.before_closure') o
    UNION
    SELECT h.principal,h.command_id,json_extract(o.value,'$.id'),json_extract(o.value,'$.revision')
    FROM supersession_history_captures h,json_each(h.witness,'$.result_closure') o
    UNION
    SELECT principal,command_id,json_extract(record,'$.object_id'),
        json_extract(record,'$.value.object.revision')
    FROM supersession_history_records WHERE json_extract(record,'$.field')='object';

CREATE TABLE supersession_history_references (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    atom_id TEXT NOT NULL REFERENCES atoms(id) CHECK(length(atom_id)=36),
    revision INTEGER NOT NULL CHECK(revision>0),
    PRIMARY KEY(principal,command_id,atom_id,revision),
    FOREIGN KEY(principal,command_id) REFERENCES supersession_commands(principal,command_id)
) STRICT;
CREATE INDEX supersession_history_reference_target
    ON supersession_history_references(atom_id,revision,principal,command_id);
CREATE TRIGGER supersession_history_reference_insert_only BEFORE INSERT ON supersession_history_references
WHEN EXISTS(SELECT 1 FROM supersession_history_references WHERE principal=new.principal
    AND command_id=new.command_id AND atom_id=new.atom_id AND revision=new.revision)
    OR NOT EXISTS(SELECT 1 FROM events WHERE atom_id=new.atom_id
        AND atom_revision=new.revision AND payload_version=1)
    OR NOT (
        EXISTS(SELECT 1 FROM supersession_history_captures h,
            json_each(h.witness,'$.before_closure') o
            WHERE h.principal=new.principal AND h.command_id=new.command_id
            AND json_extract(o.value,'$.id') IS new.atom_id
            AND json_extract(o.value,'$.revision') IS new.revision)
        OR EXISTS(SELECT 1 FROM supersession_history_captures h,
            json_each(h.witness,'$.result_closure') o
            WHERE h.principal=new.principal AND h.command_id=new.command_id
            AND json_extract(o.value,'$.id') IS new.atom_id
            AND json_extract(o.value,'$.revision') IS new.revision)
        OR EXISTS(SELECT 1 FROM supersession_history_records r
            WHERE r.principal=new.principal AND r.command_id=new.command_id
            AND json_extract(r.record,'$.stage') IN ('before','result')
            AND json_extract(r.record,'$.object_id')=new.atom_id
            AND json_extract(r.record,'$.field')='object'
            AND json_extract(r.record,'$.value.object.id') IS new.atom_id
            AND json_extract(r.record,'$.value.object.revision') IS new.revision))
BEGIN SELECT RAISE(ABORT,'supersession history reference is unbound'); END;
CREATE TRIGGER supersession_history_reference_immutable BEFORE UPDATE ON supersession_history_references
BEGIN SELECT RAISE(ABORT,'supersession history reference is immutable'); END;
CREATE TRIGGER supersession_history_reference_retained BEFORE DELETE ON supersession_history_references
BEGIN SELECT RAISE(ABORT,'supersession history reference is retained'); END;

INSERT INTO supersession_history_references SELECT * FROM supersession_history_reference_values;

CREATE TRIGGER supersession_history_capture_reference_publish AFTER INSERT ON supersession_history_captures
BEGIN
    INSERT INTO supersession_history_references
    SELECT principal,command_id,atom_id,revision FROM supersession_history_reference_values
    WHERE principal=new.principal AND command_id=new.command_id;
END;
CREATE TRIGGER supersession_history_record_reference_publish AFTER INSERT ON supersession_history_records
WHEN json_extract(new.record,'$.field')='object'
BEGIN
    -- Direct NEW-row publication avoids rescanning a growing normalized history.
    INSERT INTO supersession_history_references
    SELECT new.principal,new.command_id,json_extract(new.record,'$.object_id'),
        json_extract(new.record,'$.value.object.revision')
    WHERE NOT EXISTS(SELECT 1 FROM supersession_history_references
        WHERE principal=new.principal AND command_id=new.command_id
        AND atom_id=json_extract(new.record,'$.object_id')
        AND revision=json_extract(new.record,'$.value.object.revision'));
END;
CREATE TRIGGER supersession_history_record_reference_shape BEFORE INSERT ON supersession_history_records
WHEN json_extract(new.record,'$.field')='object'
    AND (json_extract(new.record,'$.stage') NOT IN ('before','result')
        OR json_extract(new.record,'$.value.object.id') IS NOT json_extract(new.record,'$.object_id')
        OR json_type(new.record,'$.value.object.revision') IS NOT 'integer'
        OR json_extract(new.record,'$.value.object.revision')<1)
BEGIN SELECT RAISE(ABORT,'supersession history object reference is malformed'); END;
