CREATE TABLE contradiction_commands (
    principal TEXT NOT NULL CHECK(length(trim(principal))>0),
    command_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
    request TEXT NOT NULL CHECK(json_valid(request) AND length(CAST(request AS BLOB))<=65536),
    policy_version TEXT NOT NULL CHECK(policy_version='scope-policy-v1'),
    relation_id TEXT NOT NULL UNIQUE REFERENCES atoms(id),
    correlation_id TEXT NOT NULL UNIQUE,
    left_id TEXT NOT NULL REFERENCES atoms(id),
    left_revision INTEGER NOT NULL CHECK(typeof(left_revision)='integer' AND left_revision>1),
    right_id TEXT NOT NULL REFERENCES atoms(id),
    right_revision INTEGER NOT NULL CHECK(typeof(right_revision)='integer' AND right_revision>1),
    left_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    right_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    relation_event TEXT NOT NULL UNIQUE REFERENCES events(id),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(principal,command_id),
    CHECK(left_id<right_id AND relation_id<>left_id AND relation_id<>right_id)
);
CREATE TRIGGER contradiction_command_insert BEFORE INSERT ON contradiction_commands BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM contradiction_commands WHERE principal=new.principal AND command_id=new.command_id)
        THEN RAISE(ABORT,'contradiction command is immutable') END;
    SELECT CASE WHEN json_extract(new.request,'$.command_id') IS NOT new.command_id
        OR json_extract(new.request,'$.left_id') IS NOT new.left_id
        OR json_extract(new.request,'$.right_id') IS NOT new.right_id
        OR json_extract(new.request,'$.left_revision') IS NOT new.left_revision-1
        OR json_extract(new.request,'$.right_revision') IS NOT new.right_revision-1
        THEN RAISE(ABORT,'contradiction request binding differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM object_guards g JOIN atoms a ON a.id=g.atom_id
        WHERE a.id=new.relation_id AND a.authorization_model='scope-policy-v1'
        AND json_extract(g.guard,'$.relation_type')='contradicts'
        AND json_extract(g.guard,'$.endpoints[0]')=new.left_id AND json_extract(g.guard,'$.endpoints[1]')=new.right_id)
        THEN RAISE(ABORT,'contradiction relation binding differs') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM events WHERE id=new.left_event AND atom_id=new.left_id
        AND atom_revision=new.left_revision AND kind='contradicted' AND command_id=new.correlation_id
        AND occurred_at=new.recorded_at AND json_extract(payload,'$.id')=new.left_id
        AND json_extract(payload,'$.revision')=new.left_revision)
        OR NOT EXISTS(SELECT 1 FROM events WHERE id=new.right_event AND atom_id=new.right_id
        AND atom_revision=new.right_revision AND kind='contradicted' AND command_id=new.correlation_id
        AND occurred_at=new.recorded_at AND json_extract(payload,'$.id')=new.right_id
        AND json_extract(payload,'$.revision')=new.right_revision)
        OR NOT EXISTS(SELECT 1 FROM events WHERE id=new.relation_event AND atom_id=new.relation_id
        AND atom_revision=1 AND kind='created' AND command_id=new.correlation_id AND occurred_at=new.recorded_at)
        THEN RAISE(ABORT,'contradiction event binding differs') END;
END;
CREATE TRIGGER contradiction_command_immutable BEFORE UPDATE ON contradiction_commands BEGIN
    SELECT RAISE(ABORT,'contradiction command is immutable');
END;
CREATE TRIGGER contradiction_command_retained BEFORE DELETE ON contradiction_commands BEGIN
    SELECT RAISE(ABORT,'contradiction receipt is retained');
END;

CREATE TABLE contradiction_participant_events (
    event_id TEXT PRIMARY KEY REFERENCES events(id),
    principal TEXT NOT NULL,
    command_id TEXT NOT NULL,
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    other_atom_id TEXT NOT NULL REFERENCES atoms(id),
    relation_id TEXT NOT NULL REFERENCES atoms(id),
    FOREIGN KEY(principal,command_id) REFERENCES contradiction_commands(principal,command_id),
    CHECK(atom_id<>other_atom_id)
);
CREATE TRIGGER contradiction_participant_insert BEFORE INSERT ON contradiction_participant_events BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM contradiction_participant_events WHERE event_id=new.event_id)
        THEN RAISE(ABORT,'contradiction event guard is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM contradiction_commands c WHERE c.principal=new.principal
        AND c.command_id=new.command_id AND c.relation_id=new.relation_id AND (
            c.left_event=new.event_id AND c.left_id=new.atom_id AND c.right_id=new.other_atom_id
            OR c.right_event=new.event_id AND c.right_id=new.atom_id AND c.left_id=new.other_atom_id))
        THEN RAISE(ABORT,'contradiction participant binding differs') END;
END;
CREATE TRIGGER contradiction_participant_immutable BEFORE UPDATE ON contradiction_participant_events BEGIN
    SELECT RAISE(ABORT,'contradiction event guard is immutable');
END;
CREATE TRIGGER contradiction_participant_retained BEFORE DELETE ON contradiction_participant_events BEGIN
    SELECT RAISE(ABORT,'contradiction event guard is retained');
END;
