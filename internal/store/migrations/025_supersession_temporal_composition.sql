-- TASK-037 prospective joint origin. No retained row or old migration is rewritten.
-- SQL binds exact stored metadata; canonical digests are also recomputed by Go.
CREATE TABLE supersession_temporal_compositions (
    binding_id TEXT PRIMARY KEY NOT NULL CHECK(length(binding_id)=36),
    version INTEGER NOT NULL CHECK(version=1),
    principal TEXT NOT NULL CHECK(length(trim(principal)) BETWEEN 1 AND 256),
    operation_id TEXT NOT NULL CHECK(length(operation_id)=36),
    timeline_id TEXT NOT NULL,
    before_revision INTEGER NOT NULL CHECK(before_revision BETWEEN 1 AND 1023),
    result_revision INTEGER NOT NULL CHECK(result_revision=before_revision+1),
    target_segment_id TEXT NOT NULL CHECK(length(target_segment_id)=36),
    recorded_at INTEGER NOT NULL,
    outer_fingerprint TEXT NOT NULL CHECK(length(outer_fingerprint)=64 AND outer_fingerprint NOT GLOB '*[^0-9a-f]*'),
    supersession_fingerprint TEXT NOT NULL CHECK(length(supersession_fingerprint)=64 AND supersession_fingerprint NOT GLOB '*[^0-9a-f]*'),
    temporal_fingerprint TEXT NOT NULL CHECK(length(temporal_fingerprint)=64 AND temporal_fingerprint NOT GLOB '*[^0-9a-f]*'),
    capture_sha256 TEXT NOT NULL CHECK(length(capture_sha256)=64 AND capture_sha256 NOT GLOB '*[^0-9a-f]*'),
    notification_sha256 TEXT NOT NULL CHECK(length(notification_sha256)=64 AND notification_sha256 NOT GLOB '*[^0-9a-f]*'),
    request TEXT NOT NULL CHECK(json_valid(request) AND json_type(request)='object' AND length(CAST(request AS BLOB))<=65536),
    selector TEXT NOT NULL CHECK(json_valid(selector) AND json_type(selector)='object' AND length(CAST(selector AS BLOB))<=65536),
    receipt TEXT NOT NULL CHECK(json_valid(receipt) AND json_type(receipt)='object' AND length(CAST(receipt AS BLOB))<=65536),
    old_role TEXT NOT NULL DEFAULT 'old' CHECK(old_role='old'),
    new_role TEXT NOT NULL DEFAULT 'new' CHECK(new_role='new'),
    UNIQUE(principal,operation_id),
    UNIQUE(timeline_id,result_revision),
    FOREIGN KEY(principal,operation_id) REFERENCES supersession_commands(principal,command_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(principal,operation_id) REFERENCES supersession_history_captures(principal,command_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(timeline_id,before_revision) REFERENCES temporal_frames(timeline_id,revision) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(timeline_id,result_revision) REFERENCES temporal_frames(timeline_id,revision) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(timeline_id,before_revision,target_segment_id) REFERENCES temporal_segments(timeline_id,revision,segment_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(binding_id,old_role) REFERENCES supersession_temporal_roles(binding_id,role) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(binding_id,new_role) REFERENCES supersession_temporal_roles(binding_id,role) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(binding_id) REFERENCES supersession_temporal_notifications(binding_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE supersession_temporal_roles (
    binding_id TEXT NOT NULL REFERENCES supersession_temporal_compositions(binding_id),
    role TEXT NOT NULL CHECK(role IN ('old','new')),
    atom_id TEXT NOT NULL CHECK(length(atom_id)=36) REFERENCES atoms(id),
    before_revision INTEGER NOT NULL CHECK(before_revision>0 AND before_revision<9223372036854775807),
    result_revision INTEGER NOT NULL CHECK(result_revision=before_revision+1),
    event_id TEXT NOT NULL CHECK(length(event_id)=36) REFERENCES events(id),
    assertion_id TEXT NOT NULL CHECK(length(assertion_id)=36),
    assertion_version INTEGER NOT NULL CHECK(assertion_version BETWEEN 1 AND 1024),
    evidence_id TEXT NOT NULL CHECK(length(evidence_id)=36) REFERENCES evidence_records(evidence_id),
    PRIMARY KEY(binding_id,role),
    FOREIGN KEY(assertion_id,assertion_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE TABLE supersession_temporal_notifications (
    binding_id TEXT PRIMARY KEY NOT NULL REFERENCES supersession_temporal_compositions(binding_id),
    version INTEGER NOT NULL CHECK(version=1),
    notification TEXT NOT NULL CHECK(json_valid(notification) AND json_type(notification)='object' AND length(CAST(notification AS BLOB))<=65536),
    notification_sha256 TEXT NOT NULL CHECK(length(notification_sha256)=64 AND notification_sha256 NOT GLOB '*[^0-9a-f]*')
) STRICT;

ALTER TABLE supersession_commands ADD COLUMN composition_binding_id TEXT
    REFERENCES supersession_temporal_compositions(binding_id) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE temporal_frames ADD COLUMN composition_binding_id TEXT
    REFERENCES supersession_temporal_compositions(binding_id) DEFERRABLE INITIALLY DEFERRED;

-- A child is marked at original INSERT, never attached to an existing parent.
CREATE TRIGGER supersession_composition_origin BEFORE INSERT ON supersession_commands
WHEN new.composition_binding_id IS NOT NULL BEGIN
    SELECT CASE WHEN length(new.composition_binding_id)<>36 OR EXISTS(
        SELECT 1 FROM supersession_temporal_compositions WHERE binding_id=new.composition_binding_id)
        THEN RAISE(ABORT,'composition child origin differs') END;
END;
CREATE TRIGGER temporal_composition_origin BEFORE INSERT ON temporal_frames
WHEN new.composition_binding_id IS NOT NULL BEGIN
    SELECT CASE WHEN length(new.composition_binding_id)<>36 OR EXISTS(
        SELECT 1 FROM supersession_temporal_compositions WHERE binding_id=new.composition_binding_id)
        THEN RAISE(ABORT,'composition child origin differs') END;
END;

-- Cover BOTH frame and BOTH segment unique keys before REPLACE can delete.
-- Marked orphans remain protected even if privileged recovery lost a parent.
CREATE TRIGGER temporal_composition_frame_insert BEFORE INSERT ON temporal_frames BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=new.timeline_id
        AND (f.revision=new.revision OR f.command_id=new.command_id)
        AND (new.composition_binding_id IS NOT NULL OR f.composition_binding_id IS NOT NULL
            OR EXISTS(SELECT 1 FROM supersession_temporal_compositions p WHERE p.timeline_id=f.timeline_id
                AND (p.before_revision=f.revision OR p.result_revision=f.revision))))
        THEN RAISE(ABORT,'composition frame is immutable') END;
END;
CREATE TRIGGER temporal_composition_segment_insert BEFORE INSERT ON temporal_segments BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_temporal_compositions p
        WHERE p.timeline_id=new.timeline_id
        AND (p.before_revision=new.revision OR p.result_revision=new.revision))
        THEN RAISE(ABORT,'composition frame segments are sealed') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=new.timeline_id
        AND s.revision=new.revision AND (s.segment_id=new.segment_id OR s.ordinal=new.ordinal)
        AND (EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=s.timeline_id AND f.revision=s.revision
                AND f.composition_binding_id IS NOT NULL)
            OR EXISTS(SELECT 1 FROM supersession_temporal_compositions p WHERE p.timeline_id=s.timeline_id
                AND (p.before_revision=s.revision OR p.result_revision=s.revision))))
        THEN RAISE(ABORT,'composition segment is immutable') END;
END;

CREATE TRIGGER supersession_temporal_composition_insert BEFORE INSERT ON supersession_temporal_compositions BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_temporal_compositions p WHERE p.binding_id=new.binding_id
        OR p.principal=new.principal AND p.operation_id=new.operation_id
        OR p.timeline_id=new.timeline_id AND p.result_revision=new.result_revision)
        THEN RAISE(ABORT,'composition is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_commands c
        JOIN supersession_history_captures h ON h.principal=c.principal AND h.command_id=c.command_id
        JOIN temporal_frames b ON b.timeline_id=new.timeline_id AND b.revision=new.before_revision
        JOIN temporal_frames f ON f.timeline_id=new.timeline_id AND f.revision=new.result_revision
        JOIN temporal_segments t ON t.timeline_id=b.timeline_id AND t.revision=b.revision AND t.segment_id=new.target_segment_id
        WHERE c.principal=new.principal AND c.command_id=new.operation_id
        AND c.composition_binding_id IS new.binding_id AND f.composition_binding_id IS new.binding_id
        AND (SELECT count(*) FROM supersession_commands x WHERE x.composition_binding_id=new.binding_id)=1
        AND (SELECT count(*) FROM temporal_frames x WHERE x.composition_binding_id=new.binding_id)=1
        AND c.fingerprint IS new.supersession_fingerprint AND f.fingerprint IS new.temporal_fingerprint
        AND h.capture_version=1 AND h.witness_sha256 IS new.capture_sha256
        AND h.old_event=c.old_event AND h.new_event=c.new_event AND h.relation_event=c.relation_event
        AND f.principal IS new.principal AND f.command_id IS new.operation_id
        AND c.recorded_at IS new.recorded_at AND f.recorded_at IS new.recorded_at AND b.recorded_at<=new.recorded_at
        AND f.change_kind IN ('correction','world_change') AND f.target_segment_id IS new.target_segment_id
        AND json_type(new.request,'$.version') IS 'integer'
        AND json_type(new.request,'$.operation_id') IS 'text'
        AND json_type(new.request,'$.supersession') IS 'object'
        AND json_type(new.request,'$.temporal.command_id') IS 'text'
        AND json_type(new.request,'$.temporal.timeline_id') IS 'text'
        AND json_type(new.request,'$.temporal.expected_revision') IS 'integer'
        AND json_type(new.request,'$.temporal.kind') IS 'text'
        AND json_type(new.request,'$.temporal.arrival') IS 'text'
        AND json_type(new.request,'$.temporal.target_segment_id') IS 'text'
        AND json_type(new.request,'$.roles[0].role') IS 'text'
        AND json_type(new.request,'$.roles[1].role') IS 'text'
        AND json_type(new.request,'$.roles[0].atom_id') IS 'text'
        AND json_type(new.request,'$.roles[1].atom_id') IS 'text'
        AND json_type(new.request,'$.roles[0].before_revision') IS 'integer'
        AND json_type(new.request,'$.roles[1].before_revision') IS 'integer'
        AND json_type(new.request,'$.roles[0].assertion_id') IS 'text'
        AND json_type(new.request,'$.roles[1].assertion_id') IS 'text'
        AND json_type(new.request,'$.roles[0].assertion_version') IS 'integer'
        AND json_type(new.request,'$.roles[1].assertion_version') IS 'integer'
        AND json_type(new.request,'$.temporal.source.assertion_id') IS 'text'
        AND json_type(new.request,'$.temporal.source.version') IS 'integer'
        AND json_extract(new.request,'$.version') IS new.version
        AND json_extract(new.request,'$.operation_id') IS new.operation_id
        AND json_extract(new.request,'$.supersession') IS json(c.request)
        AND json_extract(new.request,'$.temporal.command_id') IS new.operation_id
        AND json_extract(new.request,'$.temporal.timeline_id') IS new.timeline_id
        AND json_extract(new.request,'$.temporal.expected_revision') IS new.before_revision
        AND json_extract(new.request,'$.temporal.kind') IS f.change_kind
        AND json_extract(new.request,'$.temporal.arrival') IS f.arrival
        AND json_extract(new.request,'$.temporal.target_segment_id') IS new.target_segment_id
        AND json_type(new.request,'$.roles') IS 'array' AND json_array_length(new.request,'$.roles')=2
        AND json_extract(new.request,'$.roles[0].role') IS 'old' AND json_extract(new.request,'$.roles[1].role') IS 'new'
        AND json_extract(new.request,'$.roles[0].atom_id') IS c.old_id
        AND json_extract(new.request,'$.roles[0].before_revision') IS c.old_revision-1
        AND json_extract(new.request,'$.roles[0].assertion_id') IS t.assertion_id
        AND json_extract(new.request,'$.roles[0].assertion_version') IS t.assertion_version
        AND json_extract(new.request,'$.roles[1].atom_id') IS c.new_id
        AND json_extract(new.request,'$.roles[1].before_revision') IS c.new_revision-1
        AND json_extract(new.request,'$.roles[1].assertion_id') IS json_extract(new.request,'$.temporal.source.assertion_id')
        AND json_extract(new.request,'$.roles[1].assertion_version') IS json_extract(new.request,'$.temporal.source.version')
        AND json_type(new.receipt,'$.version') IS 'integer'
        AND json_extract(new.receipt,'$.version') IS new.version
        AND NOT (json_extract(new.receipt,'$.supersession.version') IS NOT 1
        OR json_type(new.receipt,'$.supersession.version') IS NOT 'integer'
        OR json_extract(new.receipt,'$.supersession.command_id') IS NOT c.command_id
        OR json_type(new.receipt,'$.supersession.command_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.supersession.correlation_id') IS NOT c.correlation_id
        OR json_type(new.receipt,'$.supersession.correlation_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.supersession.relation_id') IS NOT c.relation_id
        OR json_type(new.receipt,'$.supersession.relation_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.supersession.old_id') IS NOT c.old_id
        OR json_type(new.receipt,'$.supersession.old_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.supersession.old_revision') IS NOT c.old_revision
        OR json_type(new.receipt,'$.supersession.old_revision') IS NOT 'integer'
        OR json_extract(new.receipt,'$.supersession.new_id') IS NOT c.new_id
        OR json_type(new.receipt,'$.supersession.new_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.supersession.new_revision') IS NOT c.new_revision
        OR json_type(new.receipt,'$.supersession.new_revision') IS NOT 'integer'
        OR json_extract(new.receipt,'$.supersession.duplicate') IS NOT 0
        OR json_type(new.receipt,'$.supersession.duplicate') IS NOT 'false'
        OR json_type(new.receipt,'$.supersession.duplicate') IS NOT 'false'
        OR json_extract(new.receipt,'$.temporal.timeline_id') IS NOT new.timeline_id
        OR json_type(new.receipt,'$.temporal.timeline_id') IS NOT 'text'
        OR json_extract(new.receipt,'$.temporal.revision') IS NOT new.result_revision
        OR json_type(new.receipt,'$.temporal.revision') IS NOT 'integer'
        OR json_extract(new.receipt,'$.temporal.recorded_at') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((new.recorded_at)/1000000-((new.recorded_at)<0 AND (new.recorded_at)%1000000<>0)),'unixepoch')||CASE WHEN (((new.recorded_at)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((new.recorded_at)%1000000+1000000)%1000000)),'0') END||'Z')
        OR json_type(new.receipt,'$.temporal.recorded_at') IS NOT 'text'))
        THEN RAISE(ABORT,'composition parent binding differs') END;
END;

CREATE TRIGGER supersession_temporal_role_insert BEFORE INSERT ON supersession_temporal_roles BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_temporal_roles WHERE binding_id=new.binding_id AND role=new.role)
        THEN RAISE(ABORT,'composition role is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_temporal_compositions p
        JOIN supersession_commands c ON c.principal=p.principal AND c.command_id=p.operation_id
        JOIN assertion_versions v ON v.assertion_id=new.assertion_id AND v.version=new.assertion_version
        JOIN events e ON e.id=new.event_id
        WHERE p.binding_id=new.binding_id AND v.evidence_id IS new.evidence_id
        AND c.composition_binding_id IS p.binding_id
        AND e.atom_id IS new.atom_id AND e.atom_revision IS new.result_revision
        AND e.command_id IS c.correlation_id AND e.occurred_at IS p.recorded_at
        AND (new.role='old' AND c.old_id IS new.atom_id AND c.old_revision IS new.result_revision
                AND c.old_event IS new.event_id AND e.kind='superseded'
            OR new.role='new' AND c.new_id IS new.atom_id AND c.new_revision IS new.result_revision
                AND c.new_event IS new.event_id AND e.kind='updated')
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.role') IS new.role AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.role') IS 'text'
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.atom_id') IS new.atom_id AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.atom_id') IS 'text'
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.before_revision') IS new.before_revision AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.before_revision') IS 'integer'
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_id') IS new.assertion_id AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_id') IS 'text'
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_version') IS new.assertion_version AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_version') IS 'integer'
        AND json_extract(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.evidence_id') IS new.evidence_id AND json_type(p.request,'$.roles['||(CASE new.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.evidence_id') IS 'text'
        AND (new.role='old' AND EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=p.timeline_id
                AND s.revision=p.before_revision AND s.segment_id=p.target_segment_id
                AND s.assertion_id IS new.assertion_id AND s.assertion_version IS new.assertion_version)
            OR new.role='new' AND EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=p.timeline_id
                AND s.revision=p.result_revision AND s.segment_id=p.operation_id
                AND s.assertion_id IS new.assertion_id AND s.assertion_version IS new.assertion_version)
                AND json_extract(p.request,'$.temporal.source.assertion_id') IS new.assertion_id
                AND json_extract(p.request,'$.temporal.source.version') IS new.assertion_version))
        THEN RAISE(ABORT,'composition role binding differs') END;
END;

CREATE TRIGGER supersession_temporal_notification_insert BEFORE INSERT ON supersession_temporal_notifications BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM supersession_temporal_notifications WHERE binding_id=new.binding_id)
        THEN RAISE(ABORT,'composition notification is immutable') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM supersession_temporal_compositions p
        JOIN supersession_commands c ON c.principal=p.principal AND c.command_id=p.operation_id
        JOIN supersession_history_captures h ON h.principal=p.principal AND h.command_id=p.operation_id
        WHERE p.binding_id=new.binding_id AND new.version IS p.version AND new.notification_sha256 IS p.notification_sha256
        AND h.witness_sha256 IS p.capture_sha256 AND c.composition_binding_id IS p.binding_id
        AND NOT (json_extract(new.notification,'$.version') IS NOT p.version
        OR json_type(new.notification,'$.version') IS NOT 'integer'
        OR json_extract(new.notification,'$.binding_id') IS NOT p.binding_id
        OR json_type(new.notification,'$.binding_id') IS NOT 'text'
        OR json_extract(new.notification,'$.principal') IS NOT p.principal
        OR json_type(new.notification,'$.principal') IS NOT 'text'
        OR json_extract(new.notification,'$.operation_id') IS NOT p.operation_id
        OR json_type(new.notification,'$.operation_id') IS NOT 'text'
        OR json_extract(new.notification,'$.selector') IS NOT json(p.selector)
        OR json_type(new.notification,'$.selector') IS NOT 'object'
        OR json_extract(new.notification,'$.outer_fingerprint') IS NOT p.outer_fingerprint
        OR json_type(new.notification,'$.outer_fingerprint') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession_fingerprint') IS NOT p.supersession_fingerprint
        OR json_type(new.notification,'$.supersession_fingerprint') IS NOT 'text'
        OR json_extract(new.notification,'$.temporal_fingerprint') IS NOT p.temporal_fingerprint
        OR json_type(new.notification,'$.temporal_fingerprint') IS NOT 'text'
        OR json_extract(new.notification,'$.capture_sha256') IS NOT p.capture_sha256
        OR json_type(new.notification,'$.capture_sha256') IS NOT 'text'
        OR json_extract(new.notification,'$.recorded_at') IS NOT p.recorded_at
        OR json_type(new.notification,'$.recorded_at') IS NOT 'integer'
        OR json_extract(new.notification,'$.change_kind') IS NOT json_extract(p.request,'$.temporal.kind')
        OR json_type(new.notification,'$.change_kind') IS NOT 'text'
        OR json_extract(new.notification,'$.arrival') IS NOT json_extract(p.request,'$.temporal.arrival')
        OR json_type(new.notification,'$.arrival') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.version') IS NOT 1
        OR json_type(new.notification,'$.supersession.receipt.version') IS NOT 'integer'
        OR json_extract(new.notification,'$.supersession.receipt.command_id') IS NOT c.command_id
        OR json_type(new.notification,'$.supersession.receipt.command_id') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.correlation_id') IS NOT c.correlation_id
        OR json_type(new.notification,'$.supersession.receipt.correlation_id') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.relation_id') IS NOT c.relation_id
        OR json_type(new.notification,'$.supersession.receipt.relation_id') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.old_id') IS NOT c.old_id
        OR json_type(new.notification,'$.supersession.receipt.old_id') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.old_revision') IS NOT c.old_revision
        OR json_type(new.notification,'$.supersession.receipt.old_revision') IS NOT 'integer'
        OR json_extract(new.notification,'$.supersession.receipt.new_id') IS NOT c.new_id
        OR json_type(new.notification,'$.supersession.receipt.new_id') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.receipt.new_revision') IS NOT c.new_revision
        OR json_type(new.notification,'$.supersession.receipt.new_revision') IS NOT 'integer'
        OR json_extract(new.notification,'$.supersession.receipt.duplicate') IS NOT 0
        OR json_type(new.notification,'$.supersession.receipt.duplicate') IS NOT 'false'
        OR json_type(new.notification,'$.supersession.receipt.duplicate') IS NOT 'false'
        OR json_extract(new.notification,'$.supersession.old_event') IS NOT c.old_event
        OR json_type(new.notification,'$.supersession.old_event') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.new_event') IS NOT c.new_event
        OR json_type(new.notification,'$.supersession.new_event') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.relation_event') IS NOT c.relation_event
        OR json_type(new.notification,'$.supersession.relation_event') IS NOT 'text'
        OR json_extract(new.notification,'$.supersession.change_sequence') IS NOT c.change_sequence
        OR json_type(new.notification,'$.supersession.change_sequence') IS NOT 'integer'
        OR json_type(new.notification,'$.roles') IS NOT 'array' OR json_array_length(new.notification,'$.roles') IS NOT 2
        OR (SELECT count(*) FROM supersession_temporal_roles r WHERE r.binding_id=p.binding_id) IS NOT 2
        OR EXISTS(SELECT 1 FROM supersession_temporal_roles r WHERE r.binding_id=p.binding_id AND (json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.role') IS NOT r.role OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.role') IS NOT 'text'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.atom_id') IS NOT r.atom_id OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.atom_id') IS NOT 'text'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.before_revision') IS NOT r.before_revision OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.before_revision') IS NOT 'integer'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.result_revision') IS NOT r.result_revision OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.result_revision') IS NOT 'integer'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.event_id') IS NOT r.event_id OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.event_id') IS NOT 'text'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_id') IS NOT r.assertion_id OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_id') IS NOT 'text'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_version') IS NOT r.assertion_version OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.assertion_version') IS NOT 'integer'
            OR json_extract(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.evidence_id') IS NOT r.evidence_id OR json_type(new.notification,'$.roles['||(CASE r.role WHEN 'old' THEN 0 ELSE 1 END)||']'||'.evidence_id') IS NOT 'text'))
        OR NOT EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=p.timeline_id
        AND f.revision=p.before_revision AND NOT (json_extract(new.notification,'$.before_frame.timeline_id') IS NOT f.timeline_id
        OR json_type(new.notification,'$.before_frame.timeline_id') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.revision') IS NOT f.revision
        OR json_type(new.notification,'$.before_frame.revision') IS NOT 'integer'
        OR json_extract(new.notification,'$.before_frame.command_id') IS NOT f.command_id
        OR json_type(new.notification,'$.before_frame.command_id') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.principal') IS NOT f.principal
        OR json_type(new.notification,'$.before_frame.principal') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.fingerprint') IS NOT f.fingerprint
        OR json_type(new.notification,'$.before_frame.fingerprint') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.change_kind') IS NOT f.change_kind
        OR json_type(new.notification,'$.before_frame.change_kind') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.arrival') IS NOT f.arrival
        OR json_type(new.notification,'$.before_frame.arrival') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.target_segment_id') IS NOT coalesce(f.target_segment_id,'')
        OR json_type(new.notification,'$.before_frame.target_segment_id') IS NOT 'text'
        OR json_extract(new.notification,'$.before_frame.recorded_at') IS NOT f.recorded_at
        OR json_type(new.notification,'$.before_frame.recorded_at') IS NOT 'integer'))
        OR json_type(new.notification,'$.before_frame.segments') IS NOT 'array'
        OR json_array_length(new.notification,'$.before_frame.segments') IS NOT
            (SELECT count(*) FROM temporal_segments s WHERE s.timeline_id=p.timeline_id AND s.revision=p.before_revision)
        OR json_array_length(new.notification,'$.before_frame.segments') NOT BETWEEN 1 AND 64
        OR EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=p.timeline_id AND s.revision=p.before_revision
            AND (json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.segment_id') IS NOT s.segment_id OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.segment_id') IS NOT 'text'
            OR json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.source.assertion_id') IS NOT s.assertion_id OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.source.assertion_id') IS NOT 'text'
            OR json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.source.version') IS NOT s.assertion_version OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.source.version') IS NOT 'integer'
            OR CASE WHEN s.valid_from IS NULL THEN json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT NULL ELSE s.valid_from NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT 'text' OR json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.valid_from)/1000000-((s.valid_from)<0 AND (s.valid_from)%1000000<>0)),'unixepoch')||CASE WHEN (((s.valid_from)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.valid_from)%1000000+1000000)%1000000)),'0') END||'Z') END
            OR CASE WHEN s.valid_until IS NULL THEN json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT NULL ELSE s.valid_until NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT 'text' OR json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.valid_until)/1000000-((s.valid_until)<0 AND (s.valid_until)%1000000<>0)),'unixepoch')||CASE WHEN (((s.valid_until)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.valid_until)%1000000+1000000)%1000000)),'0') END||'Z') END
            OR CASE WHEN s.review_due IS NULL THEN json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.review_due') IS NOT NULL ELSE s.review_due NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.review_due') IS NOT 'text' OR json_extract(new.notification,'$.before_frame.segments['||s.ordinal||']'||'.review_due') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.review_due)/1000000-((s.review_due)<0 AND (s.review_due)%1000000<>0)),'unixepoch')||CASE WHEN (((s.review_due)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.review_due)%1000000+1000000)%1000000)),'0') END||'Z') END))
        OR NOT EXISTS(SELECT 1 FROM temporal_frames f WHERE f.timeline_id=p.timeline_id
        AND f.revision=p.result_revision AND NOT (json_extract(new.notification,'$.result_frame.timeline_id') IS NOT f.timeline_id
        OR json_type(new.notification,'$.result_frame.timeline_id') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.revision') IS NOT f.revision
        OR json_type(new.notification,'$.result_frame.revision') IS NOT 'integer'
        OR json_extract(new.notification,'$.result_frame.command_id') IS NOT f.command_id
        OR json_type(new.notification,'$.result_frame.command_id') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.principal') IS NOT f.principal
        OR json_type(new.notification,'$.result_frame.principal') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.fingerprint') IS NOT f.fingerprint
        OR json_type(new.notification,'$.result_frame.fingerprint') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.change_kind') IS NOT f.change_kind
        OR json_type(new.notification,'$.result_frame.change_kind') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.arrival') IS NOT f.arrival
        OR json_type(new.notification,'$.result_frame.arrival') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.target_segment_id') IS NOT coalesce(f.target_segment_id,'')
        OR json_type(new.notification,'$.result_frame.target_segment_id') IS NOT 'text'
        OR json_extract(new.notification,'$.result_frame.recorded_at') IS NOT f.recorded_at
        OR json_type(new.notification,'$.result_frame.recorded_at') IS NOT 'integer'))
        OR json_type(new.notification,'$.result_frame.segments') IS NOT 'array'
        OR json_array_length(new.notification,'$.result_frame.segments') IS NOT
            (SELECT count(*) FROM temporal_segments s WHERE s.timeline_id=p.timeline_id AND s.revision=p.result_revision)
        OR json_array_length(new.notification,'$.result_frame.segments') NOT BETWEEN 1 AND 64
        OR EXISTS(SELECT 1 FROM temporal_segments s WHERE s.timeline_id=p.timeline_id AND s.revision=p.result_revision
            AND (json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.segment_id') IS NOT s.segment_id OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.segment_id') IS NOT 'text'
            OR json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.source.assertion_id') IS NOT s.assertion_id OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.source.assertion_id') IS NOT 'text'
            OR json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.source.version') IS NOT s.assertion_version OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.source.version') IS NOT 'integer'
            OR CASE WHEN s.valid_from IS NULL THEN json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT NULL ELSE s.valid_from NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT 'text' OR json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_from') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.valid_from)/1000000-((s.valid_from)<0 AND (s.valid_from)%1000000<>0)),'unixepoch')||CASE WHEN (((s.valid_from)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.valid_from)%1000000+1000000)%1000000)),'0') END||'Z') END
            OR CASE WHEN s.valid_until IS NULL THEN json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT NULL ELSE s.valid_until NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT 'text' OR json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.valid_until') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.valid_until)/1000000-((s.valid_until)<0 AND (s.valid_until)%1000000<>0)),'unixepoch')||CASE WHEN (((s.valid_until)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.valid_until)%1000000+1000000)%1000000)),'0') END||'Z') END
            OR CASE WHEN s.review_due IS NULL THEN json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.review_due') IS NOT NULL ELSE s.review_due NOT BETWEEN -62135596800000000 AND 253402300799999999 OR json_type(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.review_due') IS NOT 'text' OR json_extract(new.notification,'$.result_frame.segments['||s.ordinal||']'||'.review_due') IS NOT (strftime('%Y-%m-%dT%H:%M:%S',((s.review_due)/1000000-((s.review_due)<0 AND (s.review_due)%1000000<>0)),'unixepoch')||CASE WHEN (((s.review_due)%1000000+1000000)%1000000)=0 THEN '' ELSE '.'||rtrim(printf('%06d',(((s.review_due)%1000000+1000000)%1000000)),'0') END||'Z') END))))
        THEN RAISE(ABORT,'composition notification binding differs') END;
END;

CREATE TRIGGER supersession_temporal_compositions_immutable BEFORE UPDATE ON supersession_temporal_compositions BEGIN
    SELECT RAISE(ABORT,'composition is immutable');
END;
CREATE TRIGGER supersession_temporal_compositions_retained BEFORE DELETE ON supersession_temporal_compositions BEGIN
    SELECT RAISE(ABORT,'composition is retained');
END;

CREATE TRIGGER supersession_temporal_roles_immutable BEFORE UPDATE ON supersession_temporal_roles BEGIN
    SELECT RAISE(ABORT,'composition role is immutable');
END;
CREATE TRIGGER supersession_temporal_roles_retained BEFORE DELETE ON supersession_temporal_roles BEGIN
    SELECT RAISE(ABORT,'composition role is retained');
END;

CREATE TRIGGER supersession_temporal_notifications_immutable BEFORE UPDATE ON supersession_temporal_notifications BEGIN
    SELECT RAISE(ABORT,'composition notification is immutable');
END;
CREATE TRIGGER supersession_temporal_notifications_retained BEFORE DELETE ON supersession_temporal_notifications BEGIN
    SELECT RAISE(ABORT,'composition notification is retained');
END;
