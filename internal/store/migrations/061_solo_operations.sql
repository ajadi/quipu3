-- TASK-143 frozen Solo operations persistence, reviewed before implementation.
-- Runtime admission remains responsible for live authority and canonical digests.

PRAGMA defer_foreign_keys=ON;

CREATE TEMP TABLE erasure_objects_solo_preserved AS SELECT receipt_id,object_kind,object_id,object_revision,binding_hash FROM erasure_objects;
DROP TRIGGER erasure_object_insert_only;
DROP TRIGGER erasure_object_immutable;
DROP TRIGGER erasure_object_required;
DROP TABLE erasure_objects;
CREATE TABLE erasure_objects (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    object_kind TEXT NOT NULL CHECK(object_kind IN ('source','evidence','assertion','atom','atom_event',
        'knowledge','knowledge_command','episode','representation','representation_derivation',
        'state_effect','state_projection','state_checkpoint','state_view','maintenance_job',
        'memory_candidate','memory_effect','selection','selection_event','history_capture','history_record',
        'contradiction_command','supersession_command','temporal','composition','composition_notification',
        'temporal_composition','cutover_receipt','cutover_decision',
        'consolidation_plan','consolidation_selection','knowledge_rebuild_plan','working_context','usage_outcome','procedure','solo_payload')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
INSERT INTO erasure_objects SELECT * FROM erasure_objects_solo_preserved;
DROP TABLE erasure_objects_solo_preserved;
CREATE TRIGGER erasure_object_insert_only BEFORE INSERT ON erasure_objects
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=new.receipt_id AND object_kind=new.object_kind
        AND object_id=new.object_id AND object_revision=new.object_revision) OR
    (SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id)>=4096
BEGIN SELECT RAISE(ABORT,'erasure closure is sealed or exceeds its bound'); END;
CREATE TRIGGER erasure_object_immutable BEFORE UPDATE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is immutable'); END;
CREATE TRIGGER erasure_object_required BEFORE DELETE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is retained'); END;

CREATE INDEX erasure_object_identity ON erasure_objects(object_kind,object_id);

CREATE TABLE solo_sessions (
    session_id TEXT PRIMARY KEY NOT NULL CHECK(length(session_id)=36 AND substr(session_id,9,1)='-' AND substr(session_id,14,1)='-' AND substr(session_id,19,1)='-' AND substr(session_id,24,1)='-' AND length(replace(session_id,'-',''))=32 AND replace(session_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 512),
    binding_kind TEXT NOT NULL CHECK(binding_kind IN ('local','client')),
    binding_id TEXT NOT NULL CHECK(length(binding_id) BETWEEN 1 AND 128),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%' AND length(project_scope)>8),
    label_payload_id TEXT REFERENCES solo_payloads(payload_id),
    created_at INTEGER NOT NULL CHECK(created_at>0)
) STRICT;
CREATE TRIGGER solo_sessions_insert BEFORE INSERT ON solo_sessions BEGIN
    SELECT CASE WHEN NEW.label_payload_id IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM solo_payloads x WHERE x.payload_id=NEW.label_payload_id
        AND x.payload_state='present' AND x.core_id=NEW.core_id AND x.principal=NEW.principal
        AND x.project_scope=NEW.project_scope)
        THEN RAISE(ABORT,'session label payload binding mismatch') END;
END;
CREATE TRIGGER solo_sessions_no_update BEFORE UPDATE ON solo_sessions
BEGIN SELECT RAISE(ABORT,'session identity is immutable'); END;
CREATE TRIGGER solo_sessions_no_delete BEFORE DELETE ON solo_sessions
BEGIN SELECT RAISE(ABORT,'session registry is retained'); END;

CREATE TABLE solo_session_admissions (
    admission_id TEXT PRIMARY KEY NOT NULL CHECK(length(admission_id)=36 AND substr(admission_id,9,1)='-' AND substr(admission_id,14,1)='-' AND substr(admission_id,19,1)='-' AND substr(admission_id,24,1)='-' AND length(replace(admission_id,'-',''))=32 AND replace(admission_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    session_id TEXT NOT NULL REFERENCES solo_sessions(session_id),
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    origin_kind TEXT NOT NULL CHECK(origin_kind IN ('intake','direct')),
    origin_id TEXT NOT NULL CHECK(length(origin_id)=36 AND substr(origin_id,9,1)='-' AND substr(origin_id,14,1)='-' AND substr(origin_id,19,1)='-' AND substr(origin_id,24,1)='-' AND length(replace(origin_id,'-',''))=32 AND replace(origin_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    origin_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    grant_id TEXT REFERENCES client_grants(grant_id),
    grant_revision INTEGER CHECK(grant_revision>0),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    source_scope TEXT NOT NULL CHECK(source_scope LIKE 'project:%'),
    admitted_at INTEGER NOT NULL CHECK(admitted_at>0),
    consumers_digest TEXT NOT NULL CHECK(length(consumers_digest)=64 AND consumers_digest NOT GLOB '*[^0-9a-f]*'),
    CHECK((grant_id IS NULL AND grant_revision IS NULL) OR (grant_id IS NOT NULL AND grant_revision IS NOT NULL)),
    UNIQUE(origin_kind,origin_id),
    UNIQUE(session_id,ordinal),
    UNIQUE(session_id,admission_id),
    FOREIGN KEY(admission_id) REFERENCES solo_session_admission_seals(admission_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER solo_session_admissions_insert BEFORE INSERT ON solo_session_admissions BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_session_phases p
        WHERE p.session_id=NEW.session_id AND p.phase='active'
        AND p.revision=(SELECT max(revision) FROM solo_session_phases WHERE session_id=NEW.session_id))
        THEN RAISE(ABORT,'session is not active') END;
    SELECT CASE WHEN NEW.ordinal<>(SELECT coalesce(max(ordinal),0)+1 FROM solo_session_admissions WHERE session_id=NEW.session_id)
        THEN RAISE(ABORT,'session admission ordinal is not contiguous') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_sessions s WHERE s.session_id=NEW.session_id
        AND s.project_scope=NEW.source_scope AND
        ((s.binding_kind='local' AND NEW.grant_id IS NULL) OR
         (s.binding_kind='client' AND EXISTS(SELECT 1 FROM client_grants g WHERE g.grant_id=NEW.grant_id
          AND g.owner_principal=s.principal AND g.client_id=s.binding_id AND g.project_scope=s.project_scope
          AND g.revision=NEW.grant_revision AND g.policy_epoch=NEW.policy_epoch AND g.revoked_at IS NULL
          AND NEW.admitted_at>=g.issued_at AND NEW.admitted_at<g.expires_at))))
        THEN RAISE(ABORT,'session admission binding mismatch') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_sessions s JOIN solo_payloads x ON x.payload_id=NEW.origin_payload_id
        WHERE s.session_id=NEW.session_id AND x.payload_state='present' AND x.core_id=s.core_id
        AND x.principal=s.principal AND x.project_scope=s.project_scope AND x.policy_epoch=NEW.policy_epoch)
        THEN RAISE(ABORT,'session origin payload binding mismatch') END;
END;
CREATE TRIGGER solo_session_admissions_no_update BEFORE UPDATE ON solo_session_admissions
BEGIN SELECT RAISE(ABORT,'session admission is immutable'); END;
CREATE TRIGGER solo_session_admissions_no_delete BEFORE DELETE ON solo_session_admissions
BEGIN SELECT RAISE(ABORT,'session admission is retained'); END;

CREATE TABLE solo_session_consumers (
    admission_id TEXT NOT NULL REFERENCES solo_session_admissions(admission_id),
    consumer TEXT NOT NULL CHECK(length(consumer) BETWEEN 1 AND 128),
    parent_consumer TEXT,
    work_digest TEXT NOT NULL CHECK(length(work_digest)=64 AND work_digest NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(admission_id,consumer),
    FOREIGN KEY(admission_id,parent_consumer) REFERENCES solo_session_consumers(admission_id,consumer),
    CHECK(parent_consumer IS NULL OR parent_consumer<>consumer)
) STRICT;
CREATE TRIGGER solo_session_consumers_insert BEFORE INSERT ON solo_session_consumers BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_session_admissions a JOIN solo_session_phases p ON p.session_id=a.session_id
        WHERE a.admission_id=NEW.admission_id AND p.phase IN ('active','sealing')
        AND p.revision=(SELECT max(revision) FROM solo_session_phases WHERE session_id=a.session_id))
        THEN RAISE(ABORT,'session consumer enrollment is closed') END;
    -- The deferred admission -> seal FK requires root enrollment to close before
    -- the original admission transaction commits. Only pending parents add children.
    SELECT CASE WHEN NEW.parent_consumer IS NULL AND EXISTS(
        SELECT 1 FROM solo_session_admission_seals WHERE admission_id=NEW.admission_id)
        THEN RAISE(ABORT,'admission root consumer set is sealed') END;
    SELECT CASE WHEN NEW.parent_consumer IS NOT NULL AND EXISTS(
        SELECT 1 FROM solo_session_consumer_receipts WHERE admission_id=NEW.admission_id AND consumer=NEW.parent_consumer)
        THEN RAISE(ABORT,'completed consumer cannot enroll child work') END;
END;
CREATE TRIGGER solo_session_consumers_no_update BEFORE UPDATE ON solo_session_consumers
BEGIN SELECT RAISE(ABORT,'session consumer is immutable'); END;
CREATE TRIGGER solo_session_consumers_no_delete BEFORE DELETE ON solo_session_consumers
BEGIN SELECT RAISE(ABORT,'session consumer is retained'); END;

CREATE TABLE solo_session_admission_seals (
    admission_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_session_admissions(admission_id),
    root_consumer_count INTEGER NOT NULL CHECK(root_consumer_count>=0),
    consumers_digest TEXT NOT NULL CHECK(length(consumers_digest)=64 AND consumers_digest NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE TRIGGER solo_session_admission_seals_insert BEFORE INSERT ON solo_session_admission_seals BEGIN
    SELECT CASE WHEN NEW.root_consumer_count<>(SELECT count(*) FROM solo_session_consumers WHERE admission_id=NEW.admission_id AND parent_consumer IS NULL)
        OR NEW.consumers_digest<>(SELECT consumers_digest FROM solo_session_admissions WHERE admission_id=NEW.admission_id)
        THEN RAISE(ABORT,'admission seal must match enrolled root work') END;
END;
CREATE TRIGGER solo_session_admission_seals_no_update BEFORE UPDATE ON solo_session_admission_seals
BEGIN SELECT RAISE(ABORT,'admission seal is immutable'); END;
CREATE TRIGGER solo_session_admission_seals_no_delete BEFORE DELETE ON solo_session_admission_seals
BEGIN SELECT RAISE(ABORT,'admission seal is retained'); END;

CREATE TABLE solo_session_consumer_receipts (
    admission_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    work_digest TEXT NOT NULL CHECK(length(work_digest)=64 AND work_digest NOT GLOB '*[^0-9a-f]*'),
    result_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    completed_at INTEGER NOT NULL CHECK(completed_at>0),
    PRIMARY KEY(admission_id,consumer),
    FOREIGN KEY(admission_id,consumer) REFERENCES solo_session_consumers(admission_id,consumer)
) STRICT;
CREATE TRIGGER solo_session_consumer_receipts_insert BEFORE INSERT ON solo_session_consumer_receipts BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_session_consumers c JOIN solo_session_admissions a ON a.admission_id=c.admission_id
        JOIN solo_session_phases p ON p.session_id=a.session_id WHERE c.admission_id=NEW.admission_id AND c.consumer=NEW.consumer
        AND c.work_digest=NEW.work_digest AND NEW.completed_at>=a.admitted_at AND p.phase IN ('active','sealing')
        AND p.revision=(SELECT max(revision) FROM solo_session_phases WHERE session_id=a.session_id))
        THEN RAISE(ABORT,'session completion lacks matching pending work') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id
        JOIN solo_payloads x ON x.payload_id=NEW.result_payload_id WHERE a.admission_id=NEW.admission_id
        AND x.payload_state='present' AND x.core_id=s.core_id AND x.principal=s.principal
        AND x.project_scope=s.project_scope AND x.policy_epoch=a.policy_epoch)
        THEN RAISE(ABORT,'session result payload binding mismatch') END;
END;
CREATE TRIGGER solo_session_consumer_receipts_no_update BEFORE UPDATE ON solo_session_consumer_receipts
BEGIN SELECT RAISE(ABORT,'session completion is immutable'); END;
CREATE TRIGGER solo_session_consumer_receipts_no_delete BEFORE DELETE ON solo_session_consumer_receipts
BEGIN SELECT RAISE(ABORT,'session completion is retained'); END;

CREATE TABLE solo_session_phases (
    session_id TEXT NOT NULL REFERENCES solo_sessions(session_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 3),
    phase TEXT NOT NULL CHECK(phase IN ('active','sealing','sealed')),
    admission_cutoff INTEGER CHECK(admission_cutoff>=0),
    effect_count INTEGER CHECK(effect_count>=0),
    effects_digest TEXT CHECK(length(effects_digest)=64 AND effects_digest NOT GLOB '*[^0-9a-f]*'),
    occurred_at INTEGER NOT NULL CHECK(occurred_at>0),
    command_id TEXT NOT NULL REFERENCES solo_commands(command_id),
    PRIMARY KEY(session_id,revision),
    CHECK((revision=1 AND phase='active' AND admission_cutoff IS NULL AND effect_count IS NULL AND effects_digest IS NULL)
       OR (revision=2 AND phase='sealing' AND admission_cutoff IS NOT NULL AND effect_count IS NULL AND effects_digest IS NULL)
       OR (revision=3 AND phase='sealed' AND admission_cutoff IS NOT NULL AND effect_count IS NOT NULL AND effects_digest IS NOT NULL))
) STRICT;
CREATE TRIGGER solo_session_phases_insert BEFORE INSERT ON solo_session_phases BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_sessions s ON s.session_id=NEW.session_id
        WHERE c.command_id=NEW.command_id AND c.operation=CASE NEW.revision WHEN 1 THEN 'session.begin' ELSE 'session.seal' END
        AND c.core_id=s.core_id AND c.principal=s.principal AND c.binding_kind=s.binding_kind AND c.binding_id=s.binding_id
        AND c.project_scope=s.project_scope AND NEW.occurred_at>=c.admitted_at)
        THEN RAISE(ABORT,'session phase lacks matching admitted owner command') END;
    SELECT CASE WHEN NEW.revision=1 AND EXISTS(SELECT 1 FROM solo_sessions s
        JOIN solo_payloads x ON x.payload_id=s.label_payload_id JOIN solo_commands c ON c.command_id=NEW.command_id
        WHERE s.session_id=NEW.session_id AND (x.payload_state<>'present' OR x.policy_epoch<>c.policy_epoch))
        THEN RAISE(ABORT,'session label epoch mismatch') END;
    SELECT CASE WHEN NEW.revision<>(SELECT coalesce(max(revision),0)+1 FROM solo_session_phases WHERE session_id=NEW.session_id)
        THEN RAISE(ABORT,'session phase is not contiguous') END;
    SELECT CASE WHEN NEW.occurred_at<(SELECT created_at FROM solo_sessions WHERE session_id=NEW.session_id)
        OR NEW.occurred_at<coalesce((SELECT max(occurred_at) FROM solo_session_phases WHERE session_id=NEW.session_id),0)
        THEN RAISE(ABORT,'session phase time moved backwards') END;
    SELECT CASE WHEN NEW.revision=2 AND NEW.admission_cutoff<>(SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=NEW.session_id)
        THEN RAISE(ABORT,'seal cutoff must cover all admissions') END;
    SELECT CASE WHEN NEW.revision=3 AND (NEW.admission_cutoff<>(SELECT admission_cutoff FROM solo_session_phases WHERE session_id=NEW.session_id AND revision=2)
        OR EXISTS(SELECT 1 FROM solo_session_admissions a JOIN solo_session_consumers c ON c.admission_id=a.admission_id
            LEFT JOIN solo_session_consumer_receipts r ON r.admission_id=c.admission_id AND r.consumer=c.consumer
            WHERE a.session_id=NEW.session_id AND r.admission_id IS NULL)
        OR NEW.effect_count<>(SELECT count(*) FROM solo_session_effects WHERE session_id=NEW.session_id))
        THEN RAISE(ABORT,'seal requires the original cutoff and complete drain') END;
END;
CREATE TRIGGER solo_session_phases_no_update BEFORE UPDATE ON solo_session_phases
BEGIN SELECT RAISE(ABORT,'session phase is immutable'); END;
CREATE TRIGGER solo_session_phases_no_delete BEFORE DELETE ON solo_session_phases
BEGIN SELECT RAISE(ABORT,'session phase is retained'); END;

CREATE TABLE solo_targets (
    target_ref_id TEXT PRIMARY KEY NOT NULL CHECK(length(target_ref_id)=36 AND substr(target_ref_id,9,1)='-' AND substr(target_ref_id,14,1)='-' AND substr(target_ref_id,19,1)='-' AND substr(target_ref_id,24,1)='-' AND length(replace(target_ref_id,'-',''))=32 AND replace(target_ref_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    target_kind TEXT NOT NULL CHECK(target_kind IN ('atom','assertion','knowledge','relation','working_context','procedure','state')),
    target_id TEXT CHECK(length(target_id)=36 AND substr(target_id,9,1)='-' AND substr(target_id,14,1)='-' AND substr(target_id,19,1)='-' AND substr(target_id,24,1)='-' AND length(replace(target_id,'-',''))=32 AND replace(target_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    project_scope TEXT,
    state_kind TEXT CHECK(state_kind IN ('project','task','execution','endpoint','hypothesis')),
    entity_id TEXT,
    CHECK((target_kind='state' AND target_id IS NULL AND project_scope IS NOT NULL
        AND project_scope LIKE 'project:%' AND length(project_scope)>8
        AND state_kind IS NOT NULL AND entity_id IS NOT NULL AND length(entity_id) BETWEEN 1 AND 256)
      OR (target_kind<>'state' AND target_id IS NOT NULL AND project_scope IS NULL AND state_kind IS NULL AND entity_id IS NULL))
) STRICT;
CREATE UNIQUE INDEX solo_target_uuid_identity ON solo_targets(target_kind,target_id) WHERE target_kind<>'state';
CREATE UNIQUE INDEX solo_target_state_identity ON solo_targets(project_scope,state_kind,entity_id) WHERE target_kind='state';
CREATE TRIGGER solo_targets_no_update BEFORE UPDATE ON solo_targets
BEGIN SELECT RAISE(ABORT,'typed target identity is immutable'); END;
CREATE TRIGGER solo_targets_no_delete BEFORE DELETE ON solo_targets
BEGIN SELECT RAISE(ABORT,'typed target identity is retained'); END;

-- Every content-bearing family below references an admitted payload. The envelope
-- has version solo-payload/v1, value, and exact sources [{target_ref_id,revision,role}].
-- The adapter creates this internal envelope; callers never supply target_ref_id.
-- Closing the source set is mandatory before the payload transaction commits.
CREATE TABLE solo_payloads (
    payload_id TEXT PRIMARY KEY NOT NULL CHECK(length(payload_id)=36 AND substr(payload_id,9,1)='-' AND substr(payload_id,14,1)='-' AND substr(payload_id,19,1)='-' AND substr(payload_id,24,1)='-' AND length(replace(payload_id,'-',''))=32 AND replace(payload_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 512),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%' AND length(project_scope)>8),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    payload_state TEXT NOT NULL CHECK(payload_state IN ('present','receipt_redacted')),
    content TEXT,
    content_digest TEXT NOT NULL CHECK(length(content_digest)=64 AND content_digest NOT GLOB '*[^0-9a-f]*'),
    admitted_at INTEGER NOT NULL CHECK(admitted_at>0),
    CHECK((payload_state='present' AND content IS NOT NULL AND length(CAST(content AS BLOB))<=65536
        AND json_valid(content) AND json_type(content)='object'
        AND json_extract(content,'$.version') IS 'solo-payload/v1'
        AND json_type(content,'$.sources') IS 'array' AND json_type(content,'$.value') IS NOT NULL)
      OR (payload_state='receipt_redacted' AND content IS NULL)),
    FOREIGN KEY(payload_id) REFERENCES solo_payload_seals(payload_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE solo_payload_sources (
    payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    role TEXT NOT NULL CHECK(role IN ('privacy','support')),
    PRIMARY KEY(payload_id,target_ref_id,revision,role)
) STRICT;
CREATE INDEX solo_payload_source_lookup ON solo_payload_sources(target_ref_id,revision,payload_id);
CREATE TRIGGER solo_payload_sources_insert BEFORE INSERT ON solo_payload_sources BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_payload_seals WHERE payload_id=NEW.payload_id)
      OR NOT EXISTS(SELECT 1 FROM solo_payloads p,json_each(p.content,'$.sources') s
        WHERE p.payload_id=NEW.payload_id AND p.payload_state='present'
        AND json_extract(s.value,'$.target_ref_id')=NEW.target_ref_id
        AND json_type(s.value,'$.revision')='integer' AND json_extract(s.value,'$.revision')=NEW.revision
        AND json_extract(s.value,'$.role')=NEW.role)
      THEN RAISE(ABORT,'payload source is undeclared or sealed') END;
END;
CREATE TRIGGER solo_payload_sources_no_update BEFORE UPDATE ON solo_payload_sources
BEGIN SELECT RAISE(ABORT,'payload source projection is immutable'); END;
CREATE TRIGGER solo_payload_sources_no_delete BEFORE DELETE ON solo_payload_sources
BEGIN SELECT RAISE(ABORT,'payload source projection is retained'); END;
CREATE TABLE solo_payload_seals (
    payload_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_payloads(payload_id),
    source_count INTEGER NOT NULL CHECK(source_count BETWEEN 0 AND 256),
    sources_digest TEXT NOT NULL CHECK(length(sources_digest)=64 AND sources_digest NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE TRIGGER solo_payload_seals_insert BEFORE INSERT ON solo_payload_seals BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=NEW.payload_id AND p.payload_state='present'
        AND NEW.source_count=json_array_length(p.content,'$.sources'))
      OR NEW.source_count<>(SELECT count(*) FROM solo_payload_sources WHERE payload_id=NEW.payload_id)
      THEN RAISE(ABORT,'payload seal lacks exact source coverage') END;
END;
CREATE TRIGGER solo_payload_seals_no_update BEFORE UPDATE ON solo_payload_seals
BEGIN SELECT RAISE(ABORT,'payload source seal is immutable'); END;
CREATE TRIGGER solo_payload_seals_no_delete BEFORE DELETE ON solo_payload_seals
BEGIN SELECT RAISE(ABORT,'payload source seal is retained'); END;

-- solo-erasure-schema-v1.sql adds solo_payload to erasure_objects' discriminator
-- while preserving all existing closure rows, triggers, roots and receipt seals.
-- Erasure discovery traverses this shared projection from every referenced copy.
CREATE TABLE solo_payload_redactions (
    payload_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_payloads(payload_id),
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL DEFAULT 'solo_payload' CHECK(object_kind='solo_payload'),
    object_revision INTEGER NOT NULL DEFAULT 1 CHECK(object_revision=1),
    original_digest TEXT NOT NULL CHECK(length(original_digest)=64 AND original_digest NOT GLOB '*[^0-9a-f]*'),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    FOREIGN KEY(receipt_id,object_kind,payload_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER solo_payload_redactions_insert BEFORE INSERT ON solo_payload_redactions BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_payloads p JOIN erasure_objects o
        ON o.object_id=p.payload_id AND o.object_kind='solo_payload' AND o.object_revision=1
        WHERE p.payload_id=NEW.payload_id AND p.payload_state='present' AND p.content_digest=NEW.original_digest
        AND o.receipt_id=NEW.receipt_id AND o.binding_hash=NEW.original_digest AND NEW.redacted_at>=p.admitted_at)
      OR NOT EXISTS(SELECT 1 FROM erasure_receipts r JOIN solo_payloads p ON p.core_id=r.core_id
        WHERE r.receipt_id=NEW.receipt_id AND p.payload_id=NEW.payload_id AND r.policy_epoch>=p.policy_epoch)
      THEN RAISE(ABORT,'payload redaction requires matching sealed erasure closure') END;
END;
CREATE TRIGGER solo_payload_redactions_apply AFTER INSERT ON solo_payload_redactions BEGIN
    UPDATE solo_payloads SET payload_state='receipt_redacted',content=NULL WHERE payload_id=NEW.payload_id;
END;
CREATE TRIGGER solo_payload_redactions_no_update BEFORE UPDATE ON solo_payload_redactions
BEGIN SELECT RAISE(ABORT,'payload redaction proof is immutable'); END;
CREATE TRIGGER solo_payload_redactions_no_delete BEFORE DELETE ON solo_payload_redactions
BEGIN SELECT RAISE(ABORT,'payload redaction proof is retained'); END;
CREATE TRIGGER solo_payloads_initial BEFORE INSERT ON solo_payloads WHEN NEW.payload_state<>'present'
BEGIN SELECT RAISE(ABORT,'payload must begin present'); END;
CREATE TRIGGER solo_payloads_redaction_only BEFORE UPDATE ON solo_payloads WHEN
    NEW.payload_id IS NOT OLD.payload_id OR NEW.core_id IS NOT OLD.core_id OR NEW.principal IS NOT OLD.principal
    OR NEW.project_scope IS NOT OLD.project_scope OR NEW.policy_epoch IS NOT OLD.policy_epoch
    OR NEW.content_digest IS NOT OLD.content_digest OR NEW.admitted_at IS NOT OLD.admitted_at
    OR OLD.payload_state<>'present' OR NEW.payload_state<>'receipt_redacted' OR NEW.content IS NOT NULL
    OR NOT EXISTS(SELECT 1 FROM solo_payload_redactions WHERE payload_id=OLD.payload_id AND original_digest=OLD.content_digest)
BEGIN SELECT RAISE(ABORT,'payload update lacks authorized redaction proof'); END;
CREATE TRIGGER solo_payloads_no_delete BEFORE DELETE ON solo_payloads
BEGIN SELECT RAISE(ABORT,'payload receipt identity is retained'); END;

CREATE TABLE solo_commands (
    command_id TEXT PRIMARY KEY NOT NULL CHECK(length(command_id)=36 AND substr(command_id,9,1)='-' AND substr(command_id,14,1)='-' AND substr(command_id,19,1)='-' AND substr(command_id,24,1)='-' AND length(replace(command_id,'-',''))=32 AND replace(command_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 512),
    binding_kind TEXT NOT NULL CHECK(binding_kind IN ('local','client')),
    binding_id TEXT NOT NULL CHECK(length(binding_id) BETWEEN 1 AND 128),
    project_scope TEXT NOT NULL CHECK(project_scope LIKE 'project:%' AND length(project_scope)>8),
    operation TEXT NOT NULL CHECK(operation IN ('correct.value','correct.assertion','correct.supersession',
        'session.begin','session.seal','withdraw.preview','withdraw.apply','command.resume',
        'integrity.start','integrity.step','rebuild.preview','rebuild.apply','snapshot',
        'restore.preview','restore.apply','restore.disposition')),
    request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
    request_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    preview_id TEXT REFERENCES solo_previews(preview_id) DEFERRABLE INITIALLY DEFERRED,
    grant_id TEXT REFERENCES client_grants(grant_id),
    grant_revision INTEGER CHECK(grant_revision>0),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    admitted_at INTEGER NOT NULL CHECK(admitted_at>0),
    CHECK((binding_kind='local' AND grant_id IS NULL AND grant_revision IS NULL)
        OR (binding_kind='client' AND grant_id IS NOT NULL AND grant_revision IS NOT NULL)),
    CHECK(operation NOT IN ('withdraw.apply','rebuild.apply','restore.apply') OR preview_id IS NOT NULL),
    FOREIGN KEY(command_id) REFERENCES solo_command_initial_steps(command_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
-- The initial-step FK above references a unique first-step projection below.
CREATE TABLE solo_command_initial_steps (
    command_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_commands(command_id),
    step INTEGER NOT NULL DEFAULT 1 CHECK(step=1),
    FOREIGN KEY(command_id,step) REFERENCES solo_command_steps(command_id,step) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER solo_commands_insert BEFORE INSERT ON solo_commands BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=NEW.request_payload_id
        AND p.core_id=NEW.core_id AND p.principal=NEW.principal AND p.project_scope=NEW.project_scope
        AND p.policy_epoch=NEW.policy_epoch AND p.payload_state='present' AND p.content_digest=NEW.request_digest)
      THEN RAISE(ABORT,'command request lacks matching admitted payload') END;
    SELECT CASE WHEN NEW.binding_kind='client' AND (NEW.operation IN ('integrity.start','integrity.step',
        'rebuild.preview','rebuild.apply','snapshot','restore.preview','restore.apply','restore.disposition')
      OR NOT EXISTS(SELECT 1 FROM client_grants g,json_each(g.actions) a WHERE g.grant_id=NEW.grant_id
        AND a.value='operations' AND g.owner_principal=NEW.principal AND g.client_id=NEW.binding_id
        AND g.project_scope=NEW.project_scope AND g.revision=NEW.grant_revision AND g.policy_epoch=NEW.policy_epoch
        AND g.revoked_at IS NULL AND NEW.admitted_at>=g.issued_at AND NEW.admitted_at<g.expires_at))
      THEN RAISE(ABORT,'command client binding or action is invalid') END;
    SELECT CASE WHEN NEW.operation IN ('withdraw.apply','rebuild.apply','restore.apply') AND NOT EXISTS(
        SELECT 1 FROM solo_previews p JOIN solo_preview_seals z ON z.preview_id=p.preview_id
        JOIN solo_commands c ON c.command_id=p.command_id WHERE p.preview_id=NEW.preview_id
        AND p.kind=CASE NEW.operation WHEN 'withdraw.apply' THEN 'withdrawal' WHEN 'rebuild.apply' THEN 'repair' ELSE 'restore' END
        AND c.core_id=NEW.core_id AND c.principal=NEW.principal AND c.binding_kind=NEW.binding_kind
        AND c.binding_id=NEW.binding_id AND c.project_scope=NEW.project_scope AND c.policy_epoch=NEW.policy_epoch
        AND c.grant_id IS NEW.grant_id AND c.grant_revision IS NEW.grant_revision
        AND NEW.admitted_at>=p.issued_at AND NEW.admitted_at<p.expires_at)
      THEN RAISE(ABORT,'apply requires fresh sealed preview with identical binding') END;
END;
CREATE TRIGGER solo_commands_no_update BEFORE UPDATE ON solo_commands
BEGIN SELECT RAISE(ABORT,'command admission is immutable'); END;
CREATE TRIGGER solo_commands_no_delete BEFORE DELETE ON solo_commands
BEGIN SELECT RAISE(ABORT,'command admission is retained'); END;
CREATE TRIGGER solo_command_initial_steps_no_update BEFORE UPDATE ON solo_command_initial_steps
BEGIN SELECT RAISE(ABORT,'command initial step is immutable'); END;
CREATE TRIGGER solo_command_initial_steps_no_delete BEFORE DELETE ON solo_command_initial_steps
BEGIN SELECT RAISE(ABORT,'command initial step is retained'); END;

CREATE TABLE solo_session_effects (
    session_id TEXT NOT NULL REFERENCES solo_sessions(session_id),
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    admission_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    effect_kind TEXT NOT NULL CHECK(effect_kind IN ('field','create','edge','state','support')),
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    target_revision INTEGER NOT NULL CHECK(target_revision>0),
    origin_kind TEXT NOT NULL CHECK(origin_kind IN ('intake','direct')),
    origin_id TEXT NOT NULL CHECK(length(origin_id)=36 AND substr(origin_id,9,1)='-' AND substr(origin_id,14,1)='-' AND substr(origin_id,19,1)='-' AND substr(origin_id,24,1)='-' AND length(replace(origin_id,'-',''))=32 AND replace(origin_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    origin_revision INTEGER NOT NULL CHECK(origin_revision>0),
    exact_fields_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    before_payload_id TEXT REFERENCES solo_payloads(payload_id),
    after_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    before_digest TEXT CHECK(length(before_digest)=64 AND before_digest NOT GLOB '*[^0-9a-f]*'),
    after_digest TEXT NOT NULL CHECK(length(after_digest)=64 AND after_digest NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(session_id,ordinal),
    UNIQUE(origin_kind,origin_id,origin_revision,effect_kind,target_ref_id,target_revision),
    FOREIGN KEY(session_id,admission_id) REFERENCES solo_session_admissions(session_id,admission_id),
    FOREIGN KEY(admission_id,consumer) REFERENCES solo_session_consumers(admission_id,consumer),
    FOREIGN KEY(session_id,ordinal) REFERENCES solo_effect_seals(session_id,ordinal) DEFERRABLE INITIALLY DEFERRED,
    CHECK((before_payload_id IS NULL AND before_digest IS NULL AND effect_kind='create')
        OR (before_payload_id IS NOT NULL AND before_digest IS NOT NULL))
) STRICT;
CREATE INDEX solo_session_effect_target ON solo_session_effects(target_ref_id,target_revision);
CREATE TRIGGER solo_session_effects_insert BEFORE INSERT ON solo_session_effects BEGIN
    SELECT CASE WHEN NEW.ordinal<>(SELECT coalesce(max(ordinal),0)+1 FROM solo_session_effects WHERE session_id=NEW.session_id)
      OR NOT EXISTS(SELECT 1 FROM solo_session_phases p WHERE p.session_id=NEW.session_id AND p.phase IN ('active','sealing')
        AND p.revision=(SELECT max(revision) FROM solo_session_phases WHERE session_id=NEW.session_id))
      OR EXISTS(SELECT 1 FROM solo_session_consumer_receipts WHERE admission_id=NEW.admission_id AND consumer=NEW.consumer)
      OR NOT EXISTS(SELECT 1 FROM solo_session_admissions WHERE admission_id=NEW.admission_id
        AND origin_kind=NEW.origin_kind AND origin_id=NEW.origin_id)
      THEN RAISE(ABORT,'effect lacks open enrolled origin work') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=NEW.after_payload_id
        AND payload_state='present' AND content_digest=NEW.after_digest)
      OR (NEW.before_payload_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=NEW.before_payload_id
        AND payload_state='present' AND content_digest=NEW.before_digest))
      THEN RAISE(ABORT,'effect images lack matching admitted digests') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_payloads p JOIN solo_sessions s ON s.session_id=NEW.session_id
        JOIN solo_session_admissions a ON a.admission_id=NEW.admission_id
        WHERE p.payload_id IN (NEW.exact_fields_payload_id,NEW.before_payload_id,NEW.after_payload_id)
        AND (p.payload_state<>'present' OR p.core_id<>s.core_id OR p.principal<>s.principal
            OR p.project_scope<>s.project_scope OR p.policy_epoch<>a.policy_epoch))
      THEN RAISE(ABORT,'effect payload binding mismatch') END;
END;
CREATE TRIGGER solo_session_effects_no_update BEFORE UPDATE ON solo_session_effects
BEGIN SELECT RAISE(ABORT,'session effect is immutable'); END;
CREATE TRIGGER solo_session_effects_no_delete BEFORE DELETE ON solo_session_effects
BEGIN SELECT RAISE(ABORT,'session effect receipt is retained'); END;

CREATE TABLE solo_effect_sources (
    session_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    role TEXT NOT NULL CHECK(role IN ('privacy','support')),
    PRIMARY KEY(session_id,ordinal,target_ref_id,revision,role),
    FOREIGN KEY(session_id,ordinal) REFERENCES solo_session_effects(session_id,ordinal)
) STRICT;
CREATE INDEX solo_effect_source_lookup ON solo_effect_sources(target_ref_id,revision);
CREATE TRIGGER solo_effect_sources_insert BEFORE INSERT ON solo_effect_sources BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_effect_seals WHERE session_id=NEW.session_id AND ordinal=NEW.ordinal)
      OR NOT EXISTS(SELECT 1 FROM solo_session_effects e JOIN solo_payload_sources s
        ON s.payload_id IN (e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id)
        WHERE e.session_id=NEW.session_id AND e.ordinal=NEW.ordinal
        AND s.target_ref_id=NEW.target_ref_id AND s.revision=NEW.revision AND s.role=NEW.role)
      THEN RAISE(ABORT,'effect source is undeclared or sealed') END;
END;
CREATE TRIGGER solo_effect_sources_no_update BEFORE UPDATE ON solo_effect_sources
BEGIN SELECT RAISE(ABORT,'effect source projection is immutable'); END;
CREATE TRIGGER solo_effect_sources_no_delete BEFORE DELETE ON solo_effect_sources
BEGIN SELECT RAISE(ABORT,'effect source projection is retained'); END;
CREATE TABLE solo_effect_seals (
    session_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    source_count INTEGER NOT NULL CHECK(source_count BETWEEN 0 AND 768),
    sources_digest TEXT NOT NULL CHECK(length(sources_digest)=64 AND sources_digest NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(session_id,ordinal),
    FOREIGN KEY(session_id,ordinal) REFERENCES solo_session_effects(session_id,ordinal)
) STRICT;
CREATE TRIGGER solo_effect_seals_insert BEFORE INSERT ON solo_effect_seals BEGIN
    SELECT CASE WHEN NEW.source_count<>(SELECT count(*) FROM solo_effect_sources WHERE session_id=NEW.session_id AND ordinal=NEW.ordinal)
      OR EXISTS(SELECT 1 FROM solo_session_effects e JOIN solo_payload_sources s
        ON s.payload_id IN (e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id)
        WHERE e.session_id=NEW.session_id AND e.ordinal=NEW.ordinal AND NOT EXISTS(
            SELECT 1 FROM solo_effect_sources x WHERE x.session_id=e.session_id AND x.ordinal=e.ordinal
            AND x.target_ref_id=s.target_ref_id AND x.revision=s.revision AND x.role=s.role))
      OR EXISTS(SELECT 1 FROM solo_session_effects e WHERE e.session_id=NEW.session_id AND e.ordinal=NEW.ordinal
        AND EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id IN(e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id)
            AND NOT EXISTS(SELECT 1 FROM solo_payload_seals z WHERE z.payload_id=p.payload_id)))
      THEN RAISE(ABORT,'effect seal lacks exact closed source coverage') END;
END;
CREATE TRIGGER solo_effect_seals_no_update BEFORE UPDATE ON solo_effect_seals
BEGIN SELECT RAISE(ABORT,'effect source seal is immutable'); END;
CREATE TRIGGER solo_effect_seals_no_delete BEFORE DELETE ON solo_effect_seals
BEGIN SELECT RAISE(ABORT,'effect source seal is retained'); END;

CREATE TABLE solo_previews (
    preview_id TEXT PRIMARY KEY NOT NULL CHECK(length(preview_id)=36 AND substr(preview_id,9,1)='-' AND substr(preview_id,14,1)='-' AND substr(preview_id,19,1)='-' AND substr(preview_id,24,1)='-' AND length(replace(preview_id,'-',''))=32 AND replace(preview_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    command_id TEXT NOT NULL UNIQUE REFERENCES solo_commands(command_id),
    kind TEXT NOT NULL CHECK(kind IN ('withdrawal','repair','restore')),
    selector_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    witness_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    witness_digest TEXT NOT NULL CHECK(length(witness_digest)=64 AND witness_digest NOT GLOB '*[^0-9a-f]*'),
    issued_at INTEGER NOT NULL CHECK(issued_at>0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=300000000)
) STRICT;
CREATE TRIGGER solo_previews_insert BEFORE INSERT ON solo_previews BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=NEW.command_id
        AND c.operation=CASE NEW.kind WHEN 'withdrawal' THEN 'withdraw.preview' WHEN 'repair' THEN 'rebuild.preview' ELSE 'restore.preview' END
        AND NEW.issued_at>=c.admitted_at AND (c.grant_id IS NULL OR NEW.expires_at<=(SELECT expires_at FROM client_grants WHERE grant_id=c.grant_id)))
      OR NOT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=NEW.witness_payload_id
        AND payload_state='present' AND content_digest=NEW.witness_digest)
      THEN RAISE(ABORT,'preview lacks admitted command witness or valid expiry') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x
        ON x.payload_id IN(NEW.selector_payload_id,NEW.witness_payload_id) WHERE c.command_id=NEW.command_id
        AND (x.payload_state<>'present' OR x.core_id<>c.core_id OR x.principal<>c.principal
          OR x.project_scope<>c.project_scope OR x.policy_epoch<>c.policy_epoch))
      THEN RAISE(ABORT,'preview payload binding mismatch') END;
END;
CREATE TRIGGER solo_previews_no_update BEFORE UPDATE ON solo_previews
BEGIN SELECT RAISE(ABORT,'preview witness is immutable'); END;
CREATE TRIGGER solo_previews_no_delete BEFORE DELETE ON solo_previews
BEGIN SELECT RAISE(ABORT,'preview witness is retained'); END;
CREATE TABLE solo_preview_effects (
    preview_id TEXT NOT NULL REFERENCES solo_previews(preview_id),
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    session_id TEXT,
    session_effect_ordinal INTEGER,
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    target_revision INTEGER NOT NULL CHECK(target_revision>0),
    expected_head INTEGER NOT NULL CHECK(expected_head>0),
    inverse_kind TEXT NOT NULL CHECK(inverse_kind IN ('field','create','edge','state','support','fts','vector','state_replay','restore')),
    disposition TEXT NOT NULL CHECK(disposition IN ('apply','preserve','conflict','unknown')),
    payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64 AND payload_digest NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(preview_id,ordinal),
    FOREIGN KEY(session_id,session_effect_ordinal) REFERENCES solo_session_effects(session_id,ordinal),
    CHECK((session_id IS NULL AND session_effect_ordinal IS NULL) OR (session_id IS NOT NULL AND session_effect_ordinal IS NOT NULL))
) STRICT;
CREATE TRIGGER solo_preview_effects_insert BEFORE INSERT ON solo_preview_effects BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_preview_seals WHERE preview_id=NEW.preview_id)
      OR NEW.ordinal<>(SELECT coalesce(max(ordinal),0)+1 FROM solo_preview_effects WHERE preview_id=NEW.preview_id)
      OR NOT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=NEW.payload_id AND payload_state='present' AND content_digest=NEW.payload_digest)
      OR (NEW.session_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM solo_session_effects e
        JOIN solo_sessions s ON s.session_id=e.session_id
        JOIN solo_previews p ON p.preview_id=NEW.preview_id JOIN solo_commands c ON c.command_id=p.command_id
        WHERE e.session_id=NEW.session_id AND e.ordinal=NEW.session_effect_ordinal
        AND e.target_ref_id=NEW.target_ref_id AND e.target_revision=NEW.target_revision AND e.effect_kind=NEW.inverse_kind
        AND s.core_id=c.core_id AND s.principal=c.principal AND s.project_scope=c.project_scope
        AND s.binding_kind=c.binding_kind AND s.binding_id=c.binding_id))
      THEN RAISE(ABORT,'preview effect is stale, unmatched or sealed') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_previews p JOIN solo_commands c ON c.command_id=p.command_id
        JOIN solo_payloads x ON x.payload_id=NEW.payload_id WHERE p.preview_id=NEW.preview_id
        AND x.core_id=c.core_id AND x.principal=c.principal AND x.project_scope=c.project_scope AND x.policy_epoch=c.policy_epoch
        AND ((p.kind='withdrawal' AND NEW.inverse_kind IN ('field','create','edge','state','support'))
          OR (p.kind='repair' AND NEW.inverse_kind IN ('fts','vector','state_replay'))
          OR (p.kind='restore' AND NEW.inverse_kind='restore')))
      THEN RAISE(ABORT,'preview inverse kind or payload binding mismatch') END;
END;
CREATE TRIGGER solo_preview_effects_no_update BEFORE UPDATE ON solo_preview_effects
BEGIN SELECT RAISE(ABORT,'preview effect is immutable'); END;
CREATE TRIGGER solo_preview_effects_no_delete BEFORE DELETE ON solo_preview_effects
BEGIN SELECT RAISE(ABORT,'preview effect is retained'); END;
CREATE TABLE solo_preview_seals (
    preview_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_previews(preview_id),
    manifest_count INTEGER NOT NULL CHECK(manifest_count>=0),
    manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
    dependency_frontier_digest TEXT NOT NULL CHECK(length(dependency_frontier_digest)=64 AND dependency_frontier_digest NOT GLOB '*[^0-9a-f]*'),
    coverage_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id)
) STRICT;
CREATE TRIGGER solo_preview_seals_insert BEFORE INSERT ON solo_preview_seals BEGIN
    SELECT CASE WHEN NEW.manifest_count<>(SELECT count(*) FROM solo_preview_effects WHERE preview_id=NEW.preview_id)
      OR EXISTS(SELECT 1 FROM solo_preview_effects WHERE preview_id=NEW.preview_id AND disposition IN ('conflict','unknown'))
      THEN RAISE(ABORT,'preview does not have complete usable coverage') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_previews p JOIN solo_commands c ON c.command_id=p.command_id
        JOIN solo_payloads x ON x.payload_id=NEW.coverage_payload_id WHERE p.preview_id=NEW.preview_id
        AND x.payload_state='present' AND x.core_id=c.core_id AND x.principal=c.principal
        AND x.project_scope=c.project_scope AND x.policy_epoch=c.policy_epoch)
      THEN RAISE(ABORT,'preview coverage payload binding mismatch') END;
END;
CREATE TRIGGER solo_preview_seals_no_update BEFORE UPDATE ON solo_preview_seals
BEGIN SELECT RAISE(ABORT,'preview coverage seal is immutable'); END;
CREATE TRIGGER solo_preview_seals_no_delete BEFORE DELETE ON solo_preview_seals
BEGIN SELECT RAISE(ABORT,'preview coverage seal is retained'); END;

CREATE TABLE solo_command_steps (
    command_id TEXT NOT NULL REFERENCES solo_commands(command_id),
    step INTEGER NOT NULL CHECK(step>0),
    previous_digest TEXT CHECK(length(previous_digest)=64 AND previous_digest NOT GLOB '*[^0-9a-f]*'),
    step_digest TEXT NOT NULL CHECK(length(step_digest)=64 AND step_digest NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('accepted','barrier_committed','running','suspended','recovery_required','complete','failed')),
    next_effect_ordinal INTEGER NOT NULL CHECK(next_effect_ordinal>0),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    postcondition_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    result_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    occurred_at INTEGER NOT NULL CHECK(occurred_at>0),
    PRIMARY KEY(command_id,step),
    CHECK((step=1 AND previous_digest IS NULL) OR (step>1 AND previous_digest IS NOT NULL))
) STRICT;
CREATE TRIGGER solo_command_steps_insert BEFORE INSERT ON solo_command_steps BEGIN
    SELECT CASE WHEN NEW.step<>(SELECT coalesce(max(step),0)+1 FROM solo_command_steps WHERE command_id=NEW.command_id)
      OR (NEW.step>1 AND NOT EXISTS(SELECT 1 FROM solo_command_steps p WHERE p.command_id=NEW.command_id
        AND p.step=NEW.step-1 AND p.step_digest=NEW.previous_digest AND p.state NOT IN ('complete','failed')
        AND p.next_effect_ordinal<=NEW.next_effect_ordinal AND NEW.next_effect_ordinal-p.next_effect_ordinal<=16
        AND p.occurred_at<=NEW.occurred_at))
      OR NEW.occurred_at<(SELECT admitted_at FROM solo_commands WHERE command_id=NEW.command_id)
      THEN RAISE(ABORT,'command step breaks immutable progress chain') END;
    SELECT CASE WHEN NEW.step=1 AND (NEW.next_effect_ordinal<>1 OR NEW.policy_epoch<>(SELECT policy_epoch FROM solo_commands WHERE command_id=NEW.command_id))
      THEN RAISE(ABORT,'initial progress must start at admitted cursor and epoch') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads p
        ON p.payload_id IN(NEW.postcondition_payload_id,NEW.result_payload_id) WHERE c.command_id=NEW.command_id
        AND (p.payload_state<>'present' OR p.core_id<>c.core_id OR p.principal<>c.principal OR p.project_scope<>c.project_scope
            OR p.policy_epoch<>NEW.policy_epoch))
      THEN RAISE(ABORT,'command progress payload binding mismatch') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_commands c JOIN solo_preview_seals z ON z.preview_id=c.preview_id
        WHERE c.command_id=NEW.command_id AND c.operation IN('withdraw.apply','rebuild.apply','restore.apply')
        AND (NEW.next_effect_ordinal>z.manifest_count+1
          OR (NEW.step=1 AND NEW.state<>'accepted')
          OR (NEW.state='complete' AND NEW.next_effect_ordinal<>z.manifest_count+1)
          OR EXISTS(SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=c.preview_id AND e.disposition='apply'
            AND e.ordinal<NEW.next_effect_ordinal AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r
                WHERE r.command_id=c.command_id AND r.effect_ordinal=e.ordinal))))
      THEN RAISE(ABORT,'command cursor lacks exact applied manifest receipts') END;
    SELECT CASE WHEN NEW.step>1 AND EXISTS(SELECT 1 FROM solo_commands c JOIN solo_command_steps p
        ON p.command_id=c.command_id AND p.step=NEW.step-1 WHERE c.command_id=NEW.command_id
        AND c.operation IN('withdraw.apply','rebuild.apply','restore.apply')
        AND ((p.state='accepted' AND NEW.state NOT IN('barrier_committed','suspended','recovery_required','failed'))
          OR (p.state IN('suspended','recovery_required') AND NEW.state NOT IN('barrier_committed','running','suspended','recovery_required','failed'))
          OR NEW.policy_epoch<p.policy_epoch))
      THEN RAISE(ABORT,'apply progress bypasses its admission barrier or epoch') END;
    SELECT CASE WHEN NEW.state IN('running','complete') AND EXISTS(SELECT 1 FROM solo_commands c
        WHERE c.command_id=NEW.command_id AND c.operation IN('withdraw.apply','rebuild.apply','restore.apply')
        AND NOT EXISTS(SELECT 1 FROM solo_command_steps p WHERE p.command_id=c.command_id AND p.state='barrier_committed'))
      THEN RAISE(ABORT,'apply progress requires retained admission barrier') END;
    SELECT CASE WHEN NEW.state='barrier_committed' AND EXISTS(SELECT 1 FROM solo_commands c
        JOIN solo_preview_effects e ON e.preview_id=c.preview_id WHERE c.command_id=NEW.command_id
        AND c.operation='withdraw.apply' AND e.disposition='apply'
        AND (NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=c.command_id
            AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision)
          OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support'
            AND NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=c.command_id
                AND b.target_ref_id=s.target_ref_id AND b.revision=s.revision))))
      THEN RAISE(ABORT,'withdrawal progress lacks complete historical support barriers') END;
END;
CREATE TRIGGER solo_command_steps_no_update BEFORE UPDATE ON solo_command_steps
BEGIN SELECT RAISE(ABORT,'command step is immutable'); END;
CREATE TRIGGER solo_command_steps_no_delete BEFORE DELETE ON solo_command_steps
BEGIN SELECT RAISE(ABORT,'command step is retained'); END;

CREATE TABLE solo_compensation_receipts (
    command_id TEXT NOT NULL REFERENCES solo_commands(command_id),
    effect_ordinal INTEGER NOT NULL CHECK(effect_ordinal>0),
    preview_id TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE CHECK(length(event_id)=36 AND substr(event_id,9,1)='-' AND substr(event_id,14,1)='-' AND substr(event_id,19,1)='-' AND substr(event_id,24,1)='-' AND length(replace(event_id,'-',''))=32 AND replace(event_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    resulting_revision INTEGER NOT NULL CHECK(resulting_revision>0),
    result_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    PRIMARY KEY(command_id,effect_ordinal),
    FOREIGN KEY(preview_id,effect_ordinal) REFERENCES solo_preview_effects(preview_id,ordinal)
) STRICT;
CREATE TRIGGER solo_compensation_receipts_insert BEFORE INSERT ON solo_compensation_receipts BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_preview_effects e ON e.preview_id=c.preview_id
        WHERE c.command_id=NEW.command_id AND c.preview_id=NEW.preview_id AND e.ordinal=NEW.effect_ordinal
        AND e.target_ref_id=NEW.target_ref_id AND e.disposition='apply'
        AND ((c.operation='withdraw.apply' AND e.inverse_kind IN ('field','create','edge','state') AND NEW.resulting_revision>e.expected_head)
          OR (c.operation='withdraw.apply' AND e.inverse_kind='support' AND NEW.resulting_revision=e.expected_head)
          OR (c.operation='rebuild.apply' AND NEW.resulting_revision=e.expected_head)
          OR (c.operation='restore.apply' AND NEW.resulting_revision=e.target_revision))
        AND EXISTS(SELECT 1 FROM solo_command_steps s WHERE s.command_id=c.command_id
            AND s.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id)
            AND s.state IN('barrier_committed','running') AND NEW.effect_ordinal>=s.next_effect_ordinal
            AND NEW.effect_ordinal-s.next_effect_ordinal<16))
      THEN RAISE(ABORT,'compensation does not match accepted manifest') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x ON x.payload_id=NEW.result_payload_id
        JOIN solo_command_steps s ON s.command_id=c.command_id WHERE c.command_id=NEW.command_id
        AND s.step=(SELECT max(step) FROM solo_command_steps WHERE command_id=c.command_id)
        AND x.payload_state='present' AND x.core_id=c.core_id AND x.principal=c.principal
        AND x.project_scope=c.project_scope AND x.policy_epoch=s.policy_epoch)
      THEN RAISE(ABORT,'compensation payload binding mismatch') END;
END;
CREATE TRIGGER solo_compensation_receipts_no_update BEFORE UPDATE ON solo_compensation_receipts
BEGIN SELECT RAISE(ABORT,'compensation receipt is immutable'); END;
CREATE TRIGGER solo_compensation_receipts_no_delete BEFORE DELETE ON solo_compensation_receipts
BEGIN SELECT RAISE(ABORT,'compensation receipt is retained'); END;
CREATE TABLE solo_support_barriers (
    command_id TEXT NOT NULL REFERENCES solo_commands(command_id),
    target_ref_id TEXT NOT NULL REFERENCES solo_targets(target_ref_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    reason_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    PRIMARY KEY(command_id,target_ref_id,revision)
) STRICT;
CREATE INDEX solo_support_barrier_lookup ON solo_support_barriers(target_ref_id,revision);
CREATE TRIGGER solo_support_barriers_insert BEFORE INSERT ON solo_support_barriers BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_preview_effects e ON e.preview_id=c.preview_id
        WHERE c.command_id=NEW.command_id AND c.operation='withdraw.apply' AND e.disposition='apply'
        AND ((e.target_ref_id=NEW.target_ref_id AND e.target_revision=NEW.revision)
          OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support'
            AND s.target_ref_id=NEW.target_ref_id AND s.revision=NEW.revision))
        AND NOT EXISTS(SELECT 1 FROM solo_command_steps s WHERE s.command_id=c.command_id AND s.state IN('complete','failed')))
      THEN RAISE(ABORT,'support barrier lacks admitted withdrawal source') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x ON x.payload_id=NEW.reason_payload_id
        WHERE c.command_id=NEW.command_id AND x.payload_state='present' AND x.core_id=c.core_id
        AND x.principal=c.principal AND x.project_scope=c.project_scope AND x.policy_epoch=c.policy_epoch)
      THEN RAISE(ABORT,'support barrier payload binding mismatch') END;
END;
CREATE TRIGGER solo_support_barriers_no_update BEFORE UPDATE ON solo_support_barriers
BEGIN SELECT RAISE(ABORT,'support barrier is immutable'); END;
CREATE TRIGGER solo_support_barriers_no_delete BEFORE DELETE ON solo_support_barriers
BEGIN SELECT RAISE(ABORT,'support barrier is retained'); END;

CREATE TABLE solo_integrity_jobs (
    job_id TEXT PRIMARY KEY NOT NULL CHECK(length(job_id)=36 AND substr(job_id,9,1)='-' AND substr(job_id,14,1)='-' AND substr(job_id,19,1)='-' AND substr(job_id,24,1)='-' AND length(replace(job_id,'-',''))=32 AND replace(job_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    command_id TEXT NOT NULL UNIQUE REFERENCES solo_commands(command_id),
    artifact_id TEXT NOT NULL UNIQUE CHECK(length(artifact_id)=36 AND substr(artifact_id,9,1)='-' AND substr(artifact_id,14,1)='-' AND substr(artifact_id,19,1)='-' AND substr(artifact_id,24,1)='-' AND length(replace(artifact_id,'-',''))=32 AND replace(artifact_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    artifact_digest TEXT NOT NULL CHECK(length(artifact_digest)=64 AND artifact_digest NOT GLOB '*[^0-9a-f]*'),
    artifact_bytes INTEGER NOT NULL CHECK(artifact_bytes BETWEEN 1 AND 1073741824),
    witness_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    created_at INTEGER NOT NULL CHECK(created_at>0)
) STRICT;
CREATE TRIGGER solo_integrity_jobs_insert BEFORE INSERT ON solo_integrity_jobs WHEN
    NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x ON x.payload_id=NEW.witness_payload_id
        WHERE c.command_id=NEW.command_id AND c.operation='integrity.start' AND c.binding_kind='local'
        AND NEW.created_at>=c.admitted_at AND x.payload_state='present' AND x.core_id=c.core_id
        AND x.principal=c.principal AND x.project_scope=c.project_scope AND x.policy_epoch=c.policy_epoch)
BEGIN SELECT RAISE(ABORT,'integrity job lacks owner start command and bound witness'); END;
CREATE TRIGGER solo_integrity_jobs_no_update BEFORE UPDATE ON solo_integrity_jobs
BEGIN SELECT RAISE(ABORT,'integrity snapshot witness is immutable'); END;
CREATE TRIGGER solo_integrity_jobs_no_delete BEFORE DELETE ON solo_integrity_jobs
BEGIN SELECT RAISE(ABORT,'integrity snapshot witness is retained'); END;
CREATE TABLE solo_integrity_steps (
    job_id TEXT NOT NULL REFERENCES solo_integrity_jobs(job_id),
    step INTEGER NOT NULL CHECK(step>0),
    command_id TEXT NOT NULL UNIQUE REFERENCES solo_commands(command_id),
    previous_digest TEXT CHECK(length(previous_digest)=64 AND previous_digest NOT GLOB '*[^0-9a-f]*'),
    step_digest TEXT NOT NULL CHECK(length(step_digest)=64 AND step_digest NOT GLOB '*[^0-9a-f]*'),
    subsystem TEXT NOT NULL CHECK(subsystem IN ('sqlite','foreign_keys','fts','vector','revisions','checkpoints','retention')),
    range_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    scanned_count INTEGER NOT NULL CHECK(scanned_count>=0),
    findings_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    state TEXT NOT NULL CHECK(state IN ('incomplete','complete','failed')),
    occurred_at INTEGER NOT NULL CHECK(occurred_at>0),
    PRIMARY KEY(job_id,step),
    CHECK((step=1 AND previous_digest IS NULL) OR (step>1 AND previous_digest IS NOT NULL))
) STRICT;
CREATE TRIGGER solo_integrity_steps_insert BEFORE INSERT ON solo_integrity_steps BEGIN
    SELECT CASE WHEN NEW.step<>(SELECT coalesce(max(step),0)+1 FROM solo_integrity_steps WHERE job_id=NEW.job_id)
      OR (NEW.step>1 AND NOT EXISTS(SELECT 1 FROM solo_integrity_steps WHERE job_id=NEW.job_id AND step=NEW.step-1
        AND step_digest=NEW.previous_digest AND occurred_at<=NEW.occurred_at))
      OR NOT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_integrity_jobs j ON j.job_id=NEW.job_id
        JOIN solo_commands start ON start.command_id=j.command_id WHERE c.command_id=NEW.command_id
        AND c.operation='integrity.step' AND c.binding_kind='local' AND c.core_id=start.core_id
        AND c.principal=start.principal AND c.binding_id=start.binding_id AND c.project_scope=start.project_scope
        AND NEW.occurred_at>=c.admitted_at AND NEW.occurred_at>=j.created_at)
      THEN RAISE(ABORT,'integrity step lacks contiguous owner-bound witness') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x
        ON x.payload_id IN(NEW.range_payload_id,NEW.findings_payload_id) WHERE c.command_id=NEW.command_id
        AND (x.payload_state<>'present' OR x.core_id<>c.core_id OR x.principal<>c.principal
          OR x.project_scope<>c.project_scope OR x.policy_epoch<>c.policy_epoch))
      THEN RAISE(ABORT,'integrity step payload binding mismatch') END;
END;
CREATE TRIGGER solo_integrity_steps_no_update BEFORE UPDATE ON solo_integrity_steps
BEGIN SELECT RAISE(ABORT,'integrity coverage step is immutable'); END;
CREATE TRIGGER solo_integrity_steps_no_delete BEFORE DELETE ON solo_integrity_steps
BEGIN SELECT RAISE(ABORT,'integrity coverage step is retained'); END;
CREATE TABLE solo_restore_dispositions (
    disposition_command_id TEXT PRIMARY KEY NOT NULL REFERENCES solo_commands(command_id),
    restore_command_id TEXT NOT NULL REFERENCES solo_commands(command_id),
    decision TEXT NOT NULL CHECK(decision IN ('quarantine','reset_grants')),
    reason_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id),
    receipt_cutoff INTEGER NOT NULL CHECK(receipt_cutoff>=0),
    uncertainty_payload_id TEXT NOT NULL REFERENCES solo_payloads(payload_id)
) STRICT;
CREATE TRIGGER solo_restore_dispositions_insert BEFORE INSERT ON solo_restore_dispositions BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM solo_commands d JOIN solo_commands r ON r.command_id=NEW.restore_command_id
        WHERE d.command_id=NEW.disposition_command_id AND d.operation='restore.disposition' AND r.operation='restore.apply'
        AND d.binding_kind='local' AND r.binding_kind='local' AND d.core_id=r.core_id AND d.principal=r.principal
        AND d.binding_id=r.binding_id AND d.project_scope=r.project_scope AND d.admitted_at>=r.admitted_at)
      THEN RAISE(ABORT,'restore disposition lacks matching owner commands') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM solo_commands c JOIN solo_payloads x
        ON x.payload_id IN(NEW.reason_payload_id,NEW.uncertainty_payload_id) WHERE c.command_id=NEW.disposition_command_id
        AND (x.payload_state<>'present' OR x.core_id<>c.core_id OR x.principal<>c.principal
          OR x.project_scope<>c.project_scope OR x.policy_epoch<>c.policy_epoch))
      THEN RAISE(ABORT,'restore disposition payload binding mismatch') END;
END;
CREATE TRIGGER solo_restore_dispositions_no_update BEFORE UPDATE ON solo_restore_dispositions
BEGIN SELECT RAISE(ABORT,'restore disposition is immutable'); END;
CREATE TRIGGER solo_restore_dispositions_no_delete BEFORE DELETE ON solo_restore_dispositions
BEGIN SELECT RAISE(ABORT,'restore disposition is retained'); END;
