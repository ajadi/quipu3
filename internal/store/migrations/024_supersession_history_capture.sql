-- Prospective opt-in evidence only. No legacy history or authority is invented.
CREATE TABLE supersession_history_captures (
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    capture_version INTEGER NOT NULL CHECK(typeof(capture_version)='integer' AND capture_version=1),
    old_event TEXT NOT NULL REFERENCES events(id),
    new_event TEXT NOT NULL REFERENCES events(id),
    relation_event TEXT NOT NULL REFERENCES events(id),
    witness TEXT NOT NULL CHECK(json_valid(witness) AND json_type(witness)='object'
        AND length(CAST(witness AS BLOB))<=65536),
    witness_sha256 TEXT NOT NULL CHECK(length(witness_sha256)=64 AND witness_sha256 NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(principal,command_id),
    FOREIGN KEY(principal,command_id) REFERENCES supersession_commands(principal,command_id),
    CHECK(old_event<>new_event AND old_event<>relation_event AND new_event<>relation_event)
);
CREATE TRIGGER supersession_capture_insert BEFORE INSERT ON supersession_history_captures BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_history_captures
        WHERE principal=new.principal AND command_id=new.command_id)
        THEN RAISE(ABORT,'supersession capture is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_commands c WHERE
        c.principal=new.principal AND c.command_id=new.command_id
        AND c.old_event=new.old_event AND c.new_event=new.new_event AND c.relation_event=new.relation_event
        AND json_extract(new.witness,'$.version') IS new.capture_version
        AND json_extract(new.witness,'$.principal') IS c.principal
        AND json_extract(new.witness,'$.change_sequence') IS c.change_sequence
        AND json_extract(new.witness,'$.receipt.version') IS 1
        AND json_extract(new.witness,'$.receipt.command_id') IS c.command_id
        AND json_extract(new.witness,'$.receipt.correlation_id') IS c.correlation_id
        AND json_extract(new.witness,'$.receipt.relation_id') IS c.relation_id
        AND json_extract(new.witness,'$.receipt.old_id') IS c.old_id
        AND json_extract(new.witness,'$.receipt.old_revision') IS c.old_revision
        AND json_extract(new.witness,'$.receipt.new_id') IS c.new_id
        AND json_extract(new.witness,'$.receipt.new_revision') IS c.new_revision
        AND json_type(new.witness,'$.receipt.duplicate') IS 'false'
        AND json_extract(new.witness,'$.old.role') IS 'old'
        AND json_extract(new.witness,'$.new.role') IS 'new'
        AND json_extract(new.witness,'$.old.atom_id') IS c.old_id
        AND json_extract(new.witness,'$.new.atom_id') IS c.new_id
        AND json_extract(new.witness,'$.old.event_id') IS c.old_event
        AND json_extract(new.witness,'$.new.event_id') IS c.new_event
        AND json_extract(new.witness,'$.edge_event') IS c.relation_event
        AND json_extract(new.witness,'$.old.before.revision') IS c.old_revision-1
        AND json_extract(new.witness,'$.new.before.revision') IS c.new_revision-1
        AND json_extract(new.witness,'$.old.before.status') IS 'active'
        AND json_extract(new.witness,'$.new.before.status') IS 'active'
        AND json_type(new.witness,'$.before_closure') IS 'array'
        AND json_array_length(new.witness,'$.before_closure') BETWEEN 2 AND 256
        AND json_type(new.witness,'$.result_closure') IS 'array'
        AND json_array_length(new.witness,'$.result_closure') BETWEEN 3 AND 256
        AND EXISTS(SELECT 1 FROM json_each(new.witness,'$.before_closure') b
            WHERE json_extract(b.value,'$.id') IS c.old_id AND json_extract(b.value,'$.revision') IS c.old_revision-1)
        AND EXISTS(SELECT 1 FROM json_each(new.witness,'$.before_closure') b
            WHERE json_extract(b.value,'$.id') IS c.new_id AND json_extract(b.value,'$.revision') IS c.new_revision-1)
        AND EXISTS(SELECT 1 FROM json_each(new.witness,'$.result_closure') b
            WHERE json_extract(b.value,'$.id') IS c.old_id AND json_extract(b.value,'$.revision') IS c.old_revision)
        AND EXISTS(SELECT 1 FROM json_each(new.witness,'$.result_closure') b
            WHERE json_extract(b.value,'$.id') IS c.new_id AND json_extract(b.value,'$.revision') IS c.new_revision)
        AND EXISTS(SELECT 1 FROM json_each(new.witness,'$.result_closure') b
            WHERE json_extract(b.value,'$.id') IS c.relation_id AND json_extract(b.value,'$.revision') IS 1))
        THEN RAISE(ABORT,'supersession capture binding differs') END;
END;
CREATE TRIGGER supersession_capture_immutable BEFORE UPDATE ON supersession_history_captures BEGIN
    SELECT RAISE(ABORT,'supersession capture is immutable');
END;
CREATE TRIGGER supersession_capture_retained BEFORE DELETE ON supersession_history_captures BEGIN
    SELECT RAISE(ABORT,'supersession capture is retained');
END;

-- REPLACE may implicitly delete a row without firing DELETE triggers when
-- recursive_triggers=OFF. Protect both unique keys at incoming INSERT and UPDATE.
CREATE TRIGGER supersession_capture_event_insert BEFORE INSERT ON events WHEN EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_captures c
    ON e.id IN (c.old_event,c.new_event,c.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision
) BEGIN
    SELECT RAISE(ABORT,'captured supersession event is immutable');
END;
CREATE TRIGGER supersession_capture_event_update BEFORE UPDATE ON events WHEN EXISTS(
    SELECT 1 FROM supersession_history_captures c
    WHERE old.id IN (c.old_event,c.new_event,c.relation_event)
) OR EXISTS(
    SELECT 1 FROM events e JOIN supersession_history_captures c
    ON e.id IN (c.old_event,c.new_event,c.relation_event)
    WHERE e.id=new.id OR e.atom_id=new.atom_id AND e.atom_revision=new.atom_revision
) BEGIN
    SELECT RAISE(ABORT,'captured supersession event is immutable');
END;
CREATE TRIGGER supersession_capture_event_delete BEFORE DELETE ON events WHEN EXISTS(
    SELECT 1 FROM supersession_history_captures c
    WHERE old.id IN (c.old_event,c.new_event,c.relation_event)
) BEGIN
    SELECT RAISE(ABORT,'captured supersession event is retained');
END;
