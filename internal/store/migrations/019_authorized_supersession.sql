CREATE TABLE supersession_commands (
    change_sequence INTEGER NOT NULL UNIQUE CHECK(typeof(change_sequence)='integer' AND change_sequence>0),
    principal TEXT NOT NULL CHECK(length(trim(principal))>0),
    command_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
    request TEXT NOT NULL CHECK(json_valid(request) AND length(CAST(request AS BLOB))<=65536),
    policy_version TEXT NOT NULL CHECK(policy_version='scope-policy-v1'),
    relation_id TEXT NOT NULL UNIQUE REFERENCES atoms(id),
    correlation_id TEXT NOT NULL UNIQUE,
    old_id TEXT NOT NULL UNIQUE REFERENCES atoms(id),
    old_revision INTEGER NOT NULL CHECK(typeof(old_revision)='integer' AND old_revision>1),
    new_id TEXT NOT NULL REFERENCES atoms(id),
    new_revision INTEGER NOT NULL CHECK(typeof(new_revision)='integer' AND new_revision>1),
    old_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    new_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    relation_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    recorded_at INTEGER NOT NULL CHECK(typeof(recorded_at)='integer'),
    PRIMARY KEY(principal,command_id),
    CHECK(old_id<>new_id AND relation_id<>old_id AND relation_id<>new_id),
    CHECK(old_event<>new_event AND old_event<>relation_event AND new_event<>relation_event),
    CHECK(correlation_id<>old_event AND correlation_id<>new_event AND correlation_id<>relation_event)
);
CREATE INDEX supersession_incoming ON supersession_commands(new_id,old_id);
CREATE TRIGGER supersession_command_insert BEFORE INSERT ON supersession_commands BEGIN
    -- REPLACE can bypass DELETE triggers when recursive_triggers is off. Guard
    -- every unique identity here, including cross-column event identity.
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_commands c WHERE
        c.principal=new.principal AND c.command_id=new.command_id
        OR c.change_sequence=new.change_sequence OR c.old_id=new.old_id
        OR c.relation_id=new.relation_id OR c.correlation_id=new.correlation_id
        OR c.old_event IN (new.old_event,new.new_event,new.relation_event)
        OR c.new_event IN (new.old_event,new.new_event,new.relation_event)
        OR c.relation_event IN (new.old_event,new.new_event,new.relation_event))
        THEN RAISE(ABORT,'supersession command is immutable') END;
    SELECT CASE WHEN new.change_sequence IS NOT (SELECT coalesce(max(change_sequence),0)+1 FROM supersession_commands)
        THEN RAISE(ABORT,'supersession sequence differs') END;
    SELECT CASE WHEN json_extract(new.request,'$.version') IS NOT 1
        OR json_extract(new.request,'$.signal') IS NOT 'explicit_replacement'
        OR json_extract(new.request,'$.command_id') IS NOT new.command_id
        OR json_extract(new.request,'$.old_id') IS NOT new.old_id
        OR json_extract(new.request,'$.new_id') IS NOT new.new_id
        OR json_extract(new.request,'$.old_revision') IS NOT new.old_revision-1
        OR json_extract(new.request,'$.new_revision') IS NOT new.new_revision-1
        THEN RAISE(ABORT,'supersession request binding differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM object_guards g JOIN atoms a ON a.id=g.atom_id
        WHERE a.id=new.relation_id AND a.authorization_model='scope-policy-v1'
        AND json_extract(g.guard,'$.relation_type')='supersedes'
        AND json_array_length(g.guard,'$.endpoints')=2
        AND (json_extract(g.guard,'$.endpoints[0]')=new.old_id AND json_extract(g.guard,'$.endpoints[1]')=new.new_id
          OR json_extract(g.guard,'$.endpoints[1]')=new.old_id AND json_extract(g.guard,'$.endpoints[0]')=new.new_id))
        THEN RAISE(ABORT,'supersession relation binding differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM events WHERE id=new.old_event AND atom_id=new.old_id
        AND atom_revision=new.old_revision AND kind='superseded' AND command_id=new.correlation_id
        AND occurred_at=new.recorded_at AND payload_version=1 AND json_extract(payload,'$.id')=new.old_id
        AND json_extract(payload,'$.revision')=new.old_revision AND json_extract(payload,'$.status')='superseded')
        OR NOT EXISTS(SELECT 1 FROM events WHERE id=new.new_event AND atom_id=new.new_id
        AND atom_revision=new.new_revision AND kind='updated' AND command_id=new.correlation_id
        AND occurred_at=new.recorded_at AND payload_version=1 AND json_extract(payload,'$.id')=new.new_id
        AND json_extract(payload,'$.revision')=new.new_revision AND json_extract(payload,'$.status')='active')
        OR NOT EXISTS(SELECT 1 FROM events WHERE id=new.relation_event AND atom_id=new.relation_id
        AND atom_revision=1 AND kind='created' AND command_id=new.correlation_id AND occurred_at=new.recorded_at
        AND payload_version=1 AND json_extract(payload,'$.id')=new.relation_id
        AND json_extract(payload,'$.revision')=1 AND json_extract(payload,'$.status')='active')
        THEN RAISE(ABORT,'supersession event binding differs') END;
END;
CREATE TRIGGER supersession_command_immutable BEFORE UPDATE ON supersession_commands BEGIN
    SELECT RAISE(ABORT,'supersession command is immutable');
END;
CREATE TRIGGER supersession_command_retained BEFORE DELETE ON supersession_commands BEGIN
    SELECT RAISE(ABORT,'supersession receipt is retained');
END;

CREATE TABLE supersession_participant_events (
    event_id TEXT PRIMARY KEY REFERENCES events(id),
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('old','new')),
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    other_atom_id TEXT NOT NULL REFERENCES atoms(id),
    relation_id TEXT NOT NULL REFERENCES atoms(id),
    UNIQUE(principal,command_id,role),
    FOREIGN KEY(principal,command_id) REFERENCES supersession_commands(principal,command_id),
    CHECK(atom_id<>other_atom_id)
);
CREATE TRIGGER supersession_participant_insert BEFORE INSERT ON supersession_participant_events BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_participant_events WHERE event_id=new.event_id
        OR principal=new.principal AND command_id=new.command_id AND role=new.role)
        THEN RAISE(ABORT,'supersession event guard is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_commands c WHERE c.principal=new.principal
        AND c.command_id=new.command_id AND c.relation_id=new.relation_id AND (
            new.role='old' AND c.old_event=new.event_id AND c.old_id=new.atom_id AND c.new_id=new.other_atom_id
            OR new.role='new' AND c.new_event=new.event_id AND c.new_id=new.atom_id AND c.old_id=new.other_atom_id))
        THEN RAISE(ABORT,'supersession participant binding differs') END;
END;
CREATE TRIGGER supersession_participant_immutable BEFORE UPDATE ON supersession_participant_events BEGIN
    SELECT RAISE(ABORT,'supersession event guard is immutable');
END;
CREATE TRIGGER supersession_participant_retained BEFORE DELETE ON supersession_participant_events BEGIN
    SELECT RAISE(ABORT,'supersession event guard is retained');
END;
