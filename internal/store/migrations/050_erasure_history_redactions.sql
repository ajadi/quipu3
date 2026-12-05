-- TASK-105: remove historical payloads without rewriting command identities,
-- event bindings, digests or the semantic keys of ordinary history records.
CREATE VIEW erasure_history_copies(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,principal,command_id) AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.command_id
FROM erasure_objects o JOIN contradiction_commands c ON c.relation_id=o.object_id
WHERE o.object_kind='contradiction_command' AND o.object_revision=1
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.command_id
FROM erasure_objects o JOIN supersession_commands c ON c.relation_id=o.object_id
WHERE o.object_kind='supersession_command' AND o.object_revision=1
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.command_id
FROM erasure_objects o JOIN supersession_commands c ON c.relation_id=o.object_id
JOIN supersession_history_captures h ON h.principal=c.principal AND h.command_id=c.command_id
WHERE o.object_kind='history_capture' AND o.object_revision=1
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,r.record_index+1,c.principal,c.command_id
FROM erasure_objects o JOIN supersession_commands c ON c.relation_id=o.object_id
JOIN supersession_history_records r ON r.principal=c.principal AND r.command_id=c.command_id
WHERE o.object_kind='history_record' AND o.object_revision=1
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.operation_id
FROM erasure_objects o JOIN supersession_temporal_compositions c ON c.binding_id=o.object_id
WHERE o.object_kind='composition' AND o.object_revision=1
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.operation_id
FROM erasure_objects o JOIN supersession_temporal_compositions c ON c.binding_id=o.object_id
JOIN supersession_temporal_notifications n ON n.binding_id=c.binding_id
WHERE o.object_kind='composition_notification' AND o.object_revision=1;

CREATE TABLE erasure_history_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('contradiction_command','supersession_command','history_capture','history_record','composition','composition_notification')),
    object_id TEXT NOT NULL CHECK(length(object_id)=36),
    object_revision INTEGER NOT NULL CHECK(object_revision=1),
    copy_kind TEXT NOT NULL CHECK(copy_kind=object_kind),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision>0 AND (copy_kind='history_record' OR copy_revision=1)),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 196608),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_history_redaction_insert BEFORE INSERT ON erasure_history_redactions
WHEN EXISTS(SELECT 1 FROM erasure_history_redactions WHERE rowid=new.rowid OR
        copy_kind=new.copy_kind AND copy_id=new.copy_id AND copy_revision=new.copy_revision) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT EXISTS(SELECT 1 FROM erasure_history_copies c WHERE c.receipt_id=new.receipt_id AND c.object_kind=new.object_kind
        AND c.object_id=new.object_id AND c.object_revision=new.object_revision AND c.copy_kind=new.copy_kind
        AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision) OR NOT (
    new.copy_kind='contradiction_command' AND EXISTS(SELECT 1 FROM contradiction_commands WHERE relation_id=new.copy_id
        AND length(CAST(request AS BLOB))=new.payload_bytes) OR
    new.copy_kind='supersession_command' AND EXISTS(SELECT 1 FROM supersession_commands WHERE relation_id=new.copy_id
        AND length(CAST(request AS BLOB))=new.payload_bytes) OR
    new.copy_kind='history_capture' AND EXISTS(SELECT 1 FROM supersession_history_captures h JOIN supersession_commands c
        USING(principal,command_id) WHERE c.relation_id=new.copy_id AND length(CAST(h.witness AS BLOB))=new.payload_bytes) OR
    new.copy_kind='history_record' AND EXISTS(SELECT 1 FROM supersession_history_records r JOIN supersession_commands c
        USING(principal,command_id) WHERE c.relation_id=new.copy_id AND r.record_index+1=new.copy_revision
        AND length(CAST(r.record AS BLOB))=new.payload_bytes) OR
    new.copy_kind='composition' AND EXISTS(SELECT 1 FROM supersession_temporal_compositions WHERE binding_id=new.copy_id
        AND length(CAST(request AS BLOB))+length(CAST(selector AS BLOB))+length(CAST(receipt AS BLOB))=new.payload_bytes) OR
    new.copy_kind='composition_notification' AND EXISTS(SELECT 1 FROM supersession_temporal_notifications WHERE binding_id=new.copy_id
        AND length(CAST(notification AS BLOB))=new.payload_bytes))
BEGIN SELECT RAISE(ABORT,'history redaction requires a sealed matching copy'); END;
CREATE TRIGGER erasure_history_redaction_immutable BEFORE UPDATE ON erasure_history_redactions
BEGIN SELECT RAISE(ABORT,'history redaction markers are immutable'); END;
CREATE TRIGGER erasure_history_redaction_required BEFORE DELETE ON erasure_history_redactions
BEGIN SELECT RAISE(ABORT,'history redaction markers are retained'); END;

-- Keep the original SQL CHECK and semantic UNIQUE identity. Only the value is
-- replaced, and unknown body fields are dropped. CASE surrounds json_object so
-- an object value retains SQLite's JSON subtype instead of becoming a string.
CREATE VIEW erasure_history_record_redaction_updates AS
SELECT r.principal,r.command_id,r.record_index,m.marker,
    CASE WHEN json_type(r.record,'$.value')='text' THEN
        json_object('principal',r.principal,'command_id',r.command_id,'record_index',r.record_index,
            'format_version',1,'stage',json_extract(r.record,'$.stage'),'object_id',json_extract(r.record,'$.object_id'),
            'field',json_extract(r.record,'$.field'),'ordinal',json_extract(r.record,'$.ordinal'),'value',m.marker)
    ELSE
        json_object('principal',r.principal,'command_id',r.command_id,'record_index',r.record_index,
            'format_version',1,'stage',json_extract(r.record,'$.stage'),'object_id',json_extract(r.record,'$.object_id'),
            'field',json_extract(r.record,'$.field'),'ordinal',json_extract(r.record,'$.ordinal'),'value',json(m.marker))
    END AS record_marker
FROM supersession_history_records r JOIN supersession_commands c USING(principal,command_id)
JOIN erasure_history_redactions m ON m.copy_kind='history_record' AND m.copy_id=c.relation_id AND m.copy_revision=r.record_index+1;

DROP TRIGGER contradiction_command_immutable;
CREATE TRIGGER contradiction_command_immutable BEFORE UPDATE ON contradiction_commands WHEN NOT (
    new.rowid=old.rowid AND new.principal=old.principal AND new.command_id=old.command_id AND
    new.fingerprint=old.fingerprint AND new.policy_version=old.policy_version AND new.relation_id=old.relation_id AND
    new.correlation_id=old.correlation_id AND new.left_id=old.left_id AND new.left_revision=old.left_revision AND
    new.right_id=old.right_id AND new.right_revision=old.right_revision AND new.left_event=old.left_event AND
    new.right_event=old.right_event AND new.relation_event=old.relation_event AND new.recorded_at=old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_history_redactions m WHERE m.copy_kind='contradiction_command' AND m.copy_id=old.relation_id AND new.request=m.marker))
BEGIN SELECT RAISE(ABORT,'contradiction command requires matching payload redaction'); END;
DROP TRIGGER supersession_command_immutable;
CREATE TRIGGER supersession_command_immutable BEFORE UPDATE ON supersession_commands WHEN NOT (
    new.rowid=old.rowid AND new.change_sequence=old.change_sequence AND new.principal=old.principal AND
    new.command_id=old.command_id AND new.fingerprint=old.fingerprint AND new.policy_version=old.policy_version AND
    new.relation_id=old.relation_id AND new.correlation_id=old.correlation_id AND new.old_id=old.old_id AND
    new.old_revision=old.old_revision AND new.new_id=old.new_id AND new.new_revision=old.new_revision AND
    new.old_event=old.old_event AND new.new_event=old.new_event AND new.relation_event=old.relation_event AND
    new.recorded_at=old.recorded_at AND new.composition_binding_id IS old.composition_binding_id AND
    new.history_record_version IS old.history_record_version AND
    EXISTS(SELECT 1 FROM erasure_history_redactions m WHERE m.copy_kind='supersession_command' AND m.copy_id=old.relation_id AND new.request=m.marker))
BEGIN SELECT RAISE(ABORT,'supersession command requires matching payload redaction'); END;
DROP TRIGGER supersession_capture_immutable;
CREATE TRIGGER supersession_capture_immutable BEFORE UPDATE ON supersession_history_captures WHEN NOT (
    new.rowid=old.rowid AND new.principal=old.principal AND new.command_id=old.command_id AND
    new.capture_version=old.capture_version AND new.old_event=old.old_event AND new.new_event=old.new_event AND
    new.relation_event=old.relation_event AND new.witness_sha256=old.witness_sha256 AND
    EXISTS(SELECT 1 FROM supersession_commands c JOIN erasure_history_redactions m ON m.copy_kind='history_capture' AND m.copy_id=c.relation_id
        WHERE c.principal=old.principal AND c.command_id=old.command_id AND new.witness=m.marker))
BEGIN SELECT RAISE(ABORT,'history capture requires matching payload redaction'); END;
DROP TRIGGER supersession_history_record_update;
CREATE TRIGGER supersession_history_record_update BEFORE UPDATE ON supersession_history_records WHEN NOT (
    new.rowid=old.rowid AND new.principal=old.principal AND new.command_id=old.command_id AND new.record_index=old.record_index AND
    EXISTS(SELECT 1 FROM erasure_history_record_redaction_updates u WHERE u.principal=old.principal AND u.command_id=old.command_id
        AND u.record_index=old.record_index AND new.record=u.record_marker))
BEGIN SELECT RAISE(ABORT,'history record requires matching payload redaction'); END;
DROP TRIGGER supersession_temporal_compositions_immutable;
CREATE TRIGGER supersession_temporal_compositions_immutable BEFORE UPDATE ON supersession_temporal_compositions WHEN NOT (
    new.rowid=old.rowid AND new.binding_id=old.binding_id AND new.version=old.version AND new.principal=old.principal AND
    new.operation_id=old.operation_id AND new.timeline_id=old.timeline_id AND new.before_revision=old.before_revision AND
    new.result_revision=old.result_revision AND new.target_segment_id=old.target_segment_id AND new.recorded_at=old.recorded_at AND
    new.outer_fingerprint=old.outer_fingerprint AND new.supersession_fingerprint=old.supersession_fingerprint AND
    new.temporal_fingerprint=old.temporal_fingerprint AND new.capture_sha256=old.capture_sha256 AND
    new.notification_sha256=old.notification_sha256 AND new.old_role=old.old_role AND new.new_role=old.new_role AND
    EXISTS(SELECT 1 FROM erasure_history_redactions m WHERE m.copy_kind='composition' AND m.copy_id=old.binding_id
        AND new.request=m.marker AND new.selector=m.marker AND new.receipt=m.marker))
BEGIN SELECT RAISE(ABORT,'composition requires matching payload redaction'); END;
DROP TRIGGER supersession_temporal_notifications_immutable;
CREATE TRIGGER supersession_temporal_notifications_immutable BEFORE UPDATE ON supersession_temporal_notifications WHEN NOT (
    new.rowid=old.rowid AND new.binding_id=old.binding_id AND new.version=old.version AND new.notification_sha256=old.notification_sha256 AND
    EXISTS(SELECT 1 FROM erasure_history_redactions m WHERE m.copy_kind='composition_notification' AND m.copy_id=old.binding_id AND new.notification=m.marker))
BEGIN SELECT RAISE(ABORT,'composition notification requires matching payload redaction'); END;

-- Natural-key and explicit rowid REPLACE collisions must be rejected even when
-- recursive_triggers=OFF prevents implicit DELETE triggers from firing.
CREATE TRIGGER erased_history_contradiction_insert BEFORE INSERT ON contradiction_commands
WHEN EXISTS(SELECT 1 FROM contradiction_commands c JOIN erasure_history_redactions m
    ON m.copy_kind='contradiction_command' AND m.copy_id=c.relation_id WHERE c.rowid=new.rowid OR
    c.principal=new.principal AND c.command_id=new.command_id OR c.relation_id=new.relation_id OR c.correlation_id=new.correlation_id OR
    c.left_event=new.left_event OR c.right_event=new.right_event OR c.relation_event=new.relation_event)
BEGIN SELECT RAISE(ABORT,'erased contradiction command cannot be replaced'); END;
CREATE TRIGGER erased_history_supersession_insert BEFORE INSERT ON supersession_commands
WHEN EXISTS(SELECT 1 FROM supersession_commands c JOIN erasure_history_redactions m
    ON m.copy_kind='supersession_command' AND m.copy_id=c.relation_id WHERE c.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'erased supersession command cannot be replaced'); END;
CREATE TRIGGER erased_history_capture_insert BEFORE INSERT ON supersession_history_captures
WHEN EXISTS(SELECT 1 FROM supersession_history_captures h JOIN supersession_commands c USING(principal,command_id)
    JOIN erasure_history_redactions m ON m.copy_kind='history_capture' AND m.copy_id=c.relation_id WHERE h.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'erased history capture cannot be replaced'); END;
CREATE TRIGGER erased_history_record_insert BEFORE INSERT ON supersession_history_records
WHEN EXISTS(SELECT 1 FROM supersession_history_records r JOIN supersession_commands c USING(principal,command_id)
    JOIN erasure_history_redactions m ON m.copy_kind='history_record' AND m.copy_id=c.relation_id AND m.copy_revision=r.record_index+1 WHERE r.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'erased history record cannot be replaced'); END;
CREATE TRIGGER erased_history_composition_insert BEFORE INSERT ON supersession_temporal_compositions
WHEN EXISTS(SELECT 1 FROM supersession_temporal_compositions c JOIN erasure_history_redactions m
    ON m.copy_kind='composition' AND m.copy_id=c.binding_id WHERE c.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'erased composition cannot be replaced'); END;
CREATE TRIGGER erased_history_notification_insert BEFORE INSERT ON supersession_temporal_notifications
WHEN EXISTS(SELECT 1 FROM supersession_temporal_notifications n JOIN erasure_history_redactions m
    ON m.copy_kind='composition_notification' AND m.copy_id=n.binding_id WHERE n.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'erased composition notification cannot be replaced'); END;
