-- Prospective ordinary history. Preserve legacy commands and capture-v1 bytes.
ALTER TABLE supersession_commands ADD COLUMN history_record_version INTEGER
    CHECK(history_record_version IS NULL OR history_record_version=1);

CREATE TABLE supersession_history_record_sets (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    old_event TEXT NOT NULL REFERENCES events(id),
    new_event TEXT NOT NULL REFERENCES events(id),
    relation_event TEXT NOT NULL REFERENCES events(id),
    record_count INTEGER NOT NULL CHECK(record_count>0),
    witness_sha256 TEXT NOT NULL CHECK(length(witness_sha256)=64 AND witness_sha256 NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(principal,command_id),
    FOREIGN KEY(principal,command_id) REFERENCES supersession_commands(principal,command_id),
    CHECK(old_event<>new_event AND old_event<>relation_event AND new_event<>relation_event)
) STRICT;
CREATE TABLE supersession_history_records (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    record_index INTEGER NOT NULL CHECK(record_index>=0),
    record TEXT NOT NULL CHECK(json_valid(record) AND json_type(record)='object'
        AND length(CAST(record AS BLOB))<=65536
        AND json_extract(record,'$.principal') IS principal
        AND json_extract(record,'$.command_id') IS command_id
        AND json_type(record,'$.principal') IS 'text'
        AND json_type(record,'$.command_id') IS 'text'
        AND json_type(record,'$.record_index') IS 'integer'
        AND json_type(record,'$.format_version') IS 'integer'
        AND json_extract(record,'$.format_version') IS 1
        AND json_type(record,'$.stage') IS 'text'
        AND json_type(record,'$.object_id') IS 'text'
        AND json_type(record,'$.field') IS 'text'
        AND json_type(record,'$.ordinal') IS 'integer'
        AND (json_extract(record,'$.ordinal')>=0) IS TRUE
        AND json_extract(record,'$.record_index') IS record_index
        AND (
            (json_extract(record,'$.stage') IS 'command'
             AND json_extract(record,'$.object_id') IS ''
             AND json_extract(record,'$.field') IS 'header'
             AND json_extract(record,'$.ordinal') IS 0
             AND record_index=0 AND json_type(record,'$.value') IS 'object')
            OR
            ((json_extract(record,'$.stage') IN ('before','result')) IS TRUE
             AND (length(json_extract(record,'$.object_id'))>0) IS TRUE
             AND record_index>0
             AND (
                ((json_extract(record,'$.field') IN ('object','membership','source')) IS TRUE
                 AND json_type(record,'$.value') IS 'object')
                OR
                ((json_extract(record,'$.field') IN ('restriction','endpoint')) IS TRUE
                 AND json_type(record,'$.value') IS 'text')
             ))
        )),
    PRIMARY KEY(principal,command_id,record_index),
    FOREIGN KEY(principal,command_id) REFERENCES supersession_history_record_sets(principal,command_id)
) STRICT;

CREATE UNIQUE INDEX supersession_history_record_semantic_key
ON supersession_history_records(principal,command_id,
    json_extract(record,'$.stage'),json_extract(record,'$.object_id'),
    json_extract(record,'$.field'),json_extract(record,'$.ordinal'));

CREATE TRIGGER supersession_history_set_insert BEFORE INSERT ON supersession_history_record_sets BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_history_record_sets
        WHERE principal=new.principal AND command_id=new.command_id)
        THEN RAISE(ABORT,'supersession history is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_commands c WHERE
        c.principal=new.principal AND c.command_id=new.command_id
        AND c.history_record_version=1 AND c.composition_binding_id IS NULL
        AND c.old_event=new.old_event AND c.new_event=new.new_event AND c.relation_event=new.relation_event)
        OR EXISTS(SELECT 1 FROM supersession_history_captures c WHERE
        c.principal=new.principal AND c.command_id=new.command_id)
        THEN RAISE(ABORT,'supersession history origin differs') END;
END;
CREATE TRIGGER supersession_history_set_update BEFORE UPDATE ON supersession_history_record_sets BEGIN
    SELECT RAISE(ABORT,'supersession history is immutable');
END;
CREATE TRIGGER supersession_history_set_delete BEFORE DELETE ON supersession_history_record_sets BEGIN
    SELECT RAISE(ABORT,'supersession history is retained');
END;
CREATE TRIGGER supersession_history_record_insert BEFORE INSERT ON supersession_history_records BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_history_records
        WHERE principal=new.principal AND command_id=new.command_id AND (
            record_index=new.record_index OR (
                json_extract(record,'$.stage') IS json_extract(new.record,'$.stage')
                AND json_extract(record,'$.object_id') IS json_extract(new.record,'$.object_id')
                AND json_extract(record,'$.field') IS json_extract(new.record,'$.field')
                AND json_extract(record,'$.ordinal') IS json_extract(new.record,'$.ordinal'))))
        OR NOT EXISTS(SELECT 1 FROM supersession_history_record_sets r WHERE
        r.principal=new.principal AND r.command_id=new.command_id AND new.record_index<r.record_count)
        THEN RAISE(ABORT,'supersession history record differs') END;
END;
CREATE TRIGGER supersession_history_record_update BEFORE UPDATE ON supersession_history_records BEGIN
    SELECT RAISE(ABORT,'supersession history is immutable');
END;
CREATE TRIGGER supersession_history_record_delete BEFORE DELETE ON supersession_history_records BEGIN
    SELECT RAISE(ABORT,'supersession history is retained');
END;
-- Protect both event unique keys, including implicit REPLACE deletes.
CREATE TRIGGER supersession_history_event_insert BEFORE INSERT ON events WHEN EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_record_sets r
    ON e.id IN (r.old_event,r.new_event,r.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision
) BEGIN
    SELECT RAISE(ABORT,'supersession history event is immutable');
END;
CREATE TRIGGER supersession_history_event_update BEFORE UPDATE ON events WHEN EXISTS(
    SELECT 1 FROM supersession_history_record_sets r
    WHERE old.id IN (r.old_event,r.new_event,r.relation_event)
) OR EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_record_sets r
    ON e.id IN (r.old_event,r.new_event,r.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision
) BEGIN
    SELECT RAISE(ABORT,'supersession history event is immutable');
END;
CREATE TRIGGER supersession_history_event_delete BEFORE DELETE ON events WHEN EXISTS(
    SELECT 1 FROM supersession_history_record_sets r
    WHERE old.id IN (r.old_event,r.new_event,r.relation_event)
) BEGIN
    SELECT RAISE(ABORT,'supersession history event is retained');
END;

-- Neither representation may be attached to a command of the other format.
CREATE TRIGGER supersession_history_v1_format_insert BEFORE INSERT ON supersession_history_captures WHEN EXISTS(
 SELECT 1 FROM supersession_commands c WHERE c.principal=new.principal AND c.command_id=new.command_id AND c.history_record_version IS NOT NULL
) OR EXISTS(
 SELECT 1 FROM supersession_history_record_sets r WHERE r.principal=new.principal AND r.command_id=new.command_id
) BEGIN
 SELECT RAISE(ABORT,'supersession history format differs');
END;
