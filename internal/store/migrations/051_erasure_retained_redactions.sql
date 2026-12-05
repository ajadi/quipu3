-- TASK-105: retained-copy cleanup preserves canonical metadata and nullable stages.
-- The pure identity function is used only for GC discovery and marker admission.
-- Native table guards use sealed addresses, so ordinary stock SQLite writers
-- and read-only backup/schema tooling do not require that function.
CREATE VIEW erasure_retained_copies(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,address_a,address_b,address_c,address_d) AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.output_id,'','',''
FROM knowledge_selections c JOIN erasure_objects o ON o.object_kind='selection' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('selection',c.output_id,'','','')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.evidence_id,'','',''
FROM selection_events c JOIN erasure_objects o ON o.object_kind='selection_event' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('selection_event',c.evidence_id,'','','')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.consolidation_id,'',''
FROM consolidation_plans c JOIN erasure_objects o ON o.object_kind='consolidation_plan' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('consolidation_plan',c.principal,c.consolidation_id,'','')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.selection_id,'',''
FROM consolidation_selections c JOIN erasure_objects o ON o.object_kind='consolidation_selection' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('consolidation_selection',c.principal,c.selection_id,'','')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.principal,c.command_id,'',''
FROM knowledge_rebuild_plans c JOIN erasure_objects o ON o.object_kind='knowledge_rebuild_plan' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('knowledge_rebuild_plan',c.principal,c.command_id,'','')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.origin_id,c.table_name,c.local_key,''
FROM cutover_receipts c JOIN erasure_objects o ON o.object_kind='cutover_receipt' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('cutover_receipt',c.origin_id,c.table_name,c.local_key,'')
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,o.object_kind,o.object_id,1,c.run_id,c.source_id,c.kind,c.local_key
FROM cutover_decisions c JOIN erasure_objects o ON o.object_kind='cutover_decision' AND o.object_revision=1
    AND o.object_id=quipu_erasure_copy_id('cutover_decision',c.run_id,c.source_id,c.kind,c.local_key);

CREATE TABLE erasure_retained_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('selection','selection_event','consolidation_plan','consolidation_selection','knowledge_rebuild_plan','cutover_receipt','cutover_decision')),
    object_id TEXT NOT NULL CHECK(length(object_id)=36),
    object_revision INTEGER NOT NULL CHECK(object_revision=1),
    copy_kind TEXT NOT NULL CHECK(copy_kind=object_kind),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision=1),
    address_a TEXT NOT NULL CHECK(length(CAST(address_a AS BLOB)) BETWEEN 1 AND 65536),
    address_b TEXT NOT NULL CHECK(length(CAST(address_b AS BLOB))<=65536),
    address_c TEXT NOT NULL CHECK(length(CAST(address_c AS BLOB))<=65536),
    address_d TEXT NOT NULL CHECK(length(CAST(address_d AS BLOB))<=65536),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 98304),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    claim_marker TEXT GENERATED ALWAYS AS ('quipu.erasure-redaction:'||receipt_id) STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    UNIQUE(copy_kind,address_a,address_b,address_c,address_d),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_retained_redaction_insert BEFORE INSERT ON erasure_retained_redactions
WHEN EXISTS(SELECT 1 FROM erasure_retained_redactions WHERE rowid=new.rowid OR
        copy_kind=new.copy_kind AND (copy_id=new.copy_id AND copy_revision=new.copy_revision OR
        address_a=new.address_a AND address_b=new.address_b AND address_c=new.address_c AND address_d=new.address_d)) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT EXISTS(SELECT 1 FROM erasure_retained_copies c WHERE c.receipt_id=new.receipt_id AND c.object_kind=new.object_kind
        AND c.object_id=new.object_id AND c.object_revision=new.object_revision AND c.copy_kind=new.copy_kind
        AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision AND
        c.address_a=new.address_a AND c.address_b=new.address_b AND c.address_c=new.address_c AND c.address_d=new.address_d) OR NOT (
    new.copy_kind='selection' AND EXISTS(SELECT 1 FROM knowledge_selections c WHERE new.address_a=c.output_id AND new.address_b='' AND new.address_c='' AND new.address_d=''
        AND length(CAST(c.consumer_claim AS BLOB))=new.payload_bytes) OR
    new.copy_kind='selection_event' AND EXISTS(SELECT 1 FROM selection_events c WHERE new.address_a=c.evidence_id AND new.address_b='' AND new.address_c='' AND new.address_d=''
        AND length(CAST(c.event_metadata AS BLOB))=new.payload_bytes) OR
    new.copy_kind='consolidation_plan' AND EXISTS(SELECT 1 FROM consolidation_plans c WHERE new.address_a=c.principal AND new.address_b=c.consolidation_id AND new.address_c='' AND new.address_d=''
        AND length(CAST(c.selector AS BLOB))+length(CAST(c.request AS BLOB))+coalesce(length(CAST(c.candidate AS BLOB)),0)+coalesce(length(CAST(c.application AS BLOB)),0)=new.payload_bytes) OR
    new.copy_kind='consolidation_selection' AND EXISTS(SELECT 1 FROM consolidation_selections c WHERE new.address_a=c.principal AND new.address_b=c.selection_id AND new.address_c='' AND new.address_d=''
        AND length(CAST(c.selector AS BLOB))+length(CAST(c.request AS BLOB))+length(CAST(c.receipt AS BLOB))=new.payload_bytes) OR
    new.copy_kind='knowledge_rebuild_plan' AND EXISTS(SELECT 1 FROM knowledge_rebuild_plans c WHERE new.address_a=c.principal AND new.address_b=c.command_id AND new.address_c='' AND new.address_d=''
        AND length(CAST(c.selector AS BLOB))+length(CAST(c.plan AS BLOB))=new.payload_bytes) OR
    new.copy_kind='cutover_receipt' AND EXISTS(SELECT 1 FROM cutover_receipts c WHERE new.address_a=c.origin_id AND new.address_b=c.table_name AND new.address_c=c.local_key AND new.address_d=''
        AND length(CAST(c.payload AS BLOB))=new.payload_bytes) OR
    new.copy_kind='cutover_decision' AND EXISTS(SELECT 1 FROM cutover_decisions c WHERE new.address_a=c.run_id AND new.address_b=c.source_id AND new.address_c=c.kind AND new.address_d=c.local_key
        AND length(CAST(c.payload AS BLOB))=new.payload_bytes))
BEGIN SELECT RAISE(ABORT,'retained redaction requires a sealed matching copy'); END;
CREATE TRIGGER erasure_retained_redaction_immutable BEFORE UPDATE ON erasure_retained_redactions
BEGIN SELECT RAISE(ABORT,'retained redaction markers are immutable'); END;
CREATE TRIGGER erasure_retained_redaction_required BEFORE DELETE ON erasure_retained_redactions
BEGIN SELECT RAISE(ABORT,'retained redaction markers are retained'); END;

DROP TRIGGER selection_immutable;
CREATE TRIGGER selection_immutable BEFORE UPDATE ON knowledge_selections WHEN NOT (
    new.rowid IS old.rowid AND
    new.output_id IS old.output_id AND
    new.actor IS old.actor AND
    new.command_id IS old.command_id AND
    new.fingerprint IS old.fingerprint AND
    new.knowledge_id IS old.knowledge_id AND
    new.revision IS old.revision AND
    new.knowledge_status IS old.knowledge_status AND
    new.body_hash IS old.body_hash AND
    new.sources_hash IS old.sources_hash AND
    new.memberships IS old.memberships AND
    new.memberships_hash IS old.memberships_hash AND
    new.source_refs IS old.source_refs AND
    new.refs_hash IS old.refs_hash AND
    new.binding_hash IS old.binding_hash AND
    new.recorded_at IS old.recorded_at AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='selection' AND m.address_a=old.output_id AND m.address_b='' AND m.address_c='' AND m.address_d='' AND new.consumer_claim IS m.claim_marker))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_selection_insert BEFORE INSERT ON knowledge_selections
WHEN EXISTS(SELECT 1 FROM knowledge_selections c JOIN erasure_retained_redactions m
    ON m.copy_kind='selection' AND m.address_a=c.output_id AND m.address_b='' AND m.address_c='' AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.output_id=new.output_id OR
    c.actor=new.actor AND c.command_id=new.command_id)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER selection_events_immutable;
CREATE TRIGGER selection_events_immutable BEFORE UPDATE ON selection_events WHEN NOT (
    new.rowid IS old.rowid AND
    new.evidence_id IS old.evidence_id AND
    new.evidence_version IS old.evidence_version AND
    new.actor IS old.actor AND
    new.command_id IS old.command_id AND
    new.fingerprint IS old.fingerprint AND
    new.output_id IS old.output_id AND
    new.selection_binding_hash IS old.selection_binding_hash AND
    new.event_metadata_hash IS old.event_metadata_hash AND
    new.source_refs IS old.source_refs AND
    new.refs_hash IS old.refs_hash AND
    new.recorded_at IS old.recorded_at AND
    new.binding_hash IS old.binding_hash AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='selection_event' AND m.address_a=old.evidence_id AND m.address_b='' AND m.address_c='' AND m.address_d='' AND new.event_metadata IS m.marker))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_selection_event_insert BEFORE INSERT ON selection_events
WHEN EXISTS(SELECT 1 FROM selection_events c JOIN erasure_retained_redactions m
    ON m.copy_kind='selection_event' AND m.address_a=c.evidence_id AND m.address_b='' AND m.address_c='' AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.evidence_id=new.evidence_id OR
    c.actor=new.actor AND c.command_id=new.command_id)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER consolidation_identity;
CREATE TRIGGER consolidation_identity BEFORE UPDATE OF principal,consolidation_id,fingerprint,selector,request,job_id,plan_digest ON consolidation_plans WHEN NOT (
    new.rowid IS old.rowid AND
    new.principal IS old.principal AND
    new.consolidation_id IS old.consolidation_id AND
    new.fingerprint IS old.fingerprint AND
    new.job_id IS old.job_id AND
    new.plan_digest IS old.plan_digest AND
    new.candidate_digest IS old.candidate_digest AND
    new.application_command IS old.application_command AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_plan' AND m.address_a=old.principal AND m.address_b=old.consolidation_id AND m.address_c='' AND m.address_d='' AND new.selector IS m.marker AND new.request IS m.marker AND new.candidate IS CASE WHEN old.candidate IS NOT NULL THEN m.marker END AND new.application IS CASE WHEN old.application IS NOT NULL THEN m.marker END))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_consolidation_plan_update BEFORE UPDATE ON consolidation_plans
WHEN EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_plan' AND m.address_a=old.principal AND m.address_b=old.consolidation_id AND m.address_c='' AND m.address_d='') AND NOT (
    new.rowid IS old.rowid AND
    new.principal IS old.principal AND
    new.consolidation_id IS old.consolidation_id AND
    new.fingerprint IS old.fingerprint AND
    new.job_id IS old.job_id AND
    new.plan_digest IS old.plan_digest AND
    new.candidate_digest IS old.candidate_digest AND
    new.application_command IS old.application_command AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_plan' AND m.address_a=old.principal AND m.address_b=old.consolidation_id AND m.address_c='' AND m.address_d='' AND new.selector IS m.marker AND new.request IS m.marker AND new.candidate IS CASE WHEN old.candidate IS NOT NULL THEN m.marker END AND new.application IS CASE WHEN old.application IS NOT NULL THEN m.marker END))
BEGIN SELECT RAISE(ABORT,'erased retained metadata is immutable'); END;
CREATE TRIGGER erased_retained_consolidation_plan_insert BEFORE INSERT ON consolidation_plans
WHEN EXISTS(SELECT 1 FROM consolidation_plans c JOIN erasure_retained_redactions m
    ON m.copy_kind='consolidation_plan' AND m.address_a=c.principal AND m.address_b=c.consolidation_id AND m.address_c='' AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.principal=new.principal AND c.consolidation_id=new.consolidation_id OR
    c.job_id=new.job_id)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER consolidation_selection_immutable;
CREATE TRIGGER consolidation_selection_immutable BEFORE UPDATE ON consolidation_selections WHEN NOT (
    new.rowid IS old.rowid AND
    new.principal IS old.principal AND
    new.selection_id IS old.selection_id AND
    new.fingerprint IS old.fingerprint AND
    new.namespace IS old.namespace AND
    new.receipt_digest IS old.receipt_digest AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_selection' AND m.address_a=old.principal AND m.address_b=old.selection_id AND m.address_c='' AND m.address_d='' AND new.selector IS m.marker AND new.request IS m.marker AND new.receipt IS m.marker))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_consolidation_selection_insert BEFORE INSERT ON consolidation_selections
WHEN EXISTS(SELECT 1 FROM consolidation_selections c JOIN erasure_retained_redactions m
    ON m.copy_kind='consolidation_selection' AND m.address_a=c.principal AND m.address_b=c.selection_id AND m.address_c='' AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.principal=new.principal AND c.selection_id=new.selection_id)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER knowledge_rebuild_plan_immutable;
CREATE TRIGGER knowledge_rebuild_plan_immutable BEFORE UPDATE OF principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest ON knowledge_rebuild_plans WHEN NOT (
    new.rowid IS old.rowid AND
    new.principal IS old.principal AND
    new.command_id IS old.command_id AND
    new.fingerprint IS old.fingerprint AND
    new.target_id IS old.target_id AND
    new.target_revision IS old.target_revision AND
    new.job_id IS old.job_id AND
    new.plan_digest IS old.plan_digest AND
    new.proposal_revision IS old.proposal_revision AND
    new.proposal_recorded IS old.proposal_recorded AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='knowledge_rebuild_plan' AND m.address_a=old.principal AND m.address_b=old.command_id AND m.address_c='' AND m.address_d='' AND new.selector IS m.marker AND new.plan IS m.marker))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_knowledge_rebuild_plan_update BEFORE UPDATE ON knowledge_rebuild_plans
WHEN EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='knowledge_rebuild_plan' AND m.address_a=old.principal AND m.address_b=old.command_id AND m.address_c='' AND m.address_d='') AND NOT (
    new.rowid IS old.rowid AND
    new.principal IS old.principal AND
    new.command_id IS old.command_id AND
    new.fingerprint IS old.fingerprint AND
    new.target_id IS old.target_id AND
    new.target_revision IS old.target_revision AND
    new.job_id IS old.job_id AND
    new.plan_digest IS old.plan_digest AND
    new.proposal_revision IS old.proposal_revision AND
    new.proposal_recorded IS old.proposal_recorded AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='knowledge_rebuild_plan' AND m.address_a=old.principal AND m.address_b=old.command_id AND m.address_c='' AND m.address_d='' AND new.selector IS m.marker AND new.plan IS m.marker))
BEGIN SELECT RAISE(ABORT,'erased retained metadata is immutable'); END;
CREATE TRIGGER erased_retained_knowledge_rebuild_plan_insert BEFORE INSERT ON knowledge_rebuild_plans
WHEN EXISTS(SELECT 1 FROM knowledge_rebuild_plans c JOIN erasure_retained_redactions m
    ON m.copy_kind='knowledge_rebuild_plan' AND m.address_a=c.principal AND m.address_b=c.command_id AND m.address_c='' AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.principal=new.principal AND c.command_id=new.command_id OR
    c.job_id=new.job_id)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER cutover_receipts_immutable;
CREATE TRIGGER cutover_receipts_immutable BEFORE UPDATE ON cutover_receipts WHEN NOT (
    new.rowid IS old.rowid AND
    new.origin_id IS old.origin_id AND
    new.table_name IS old.table_name AND
    new.local_key IS old.local_key AND
    new.encoding_version IS old.encoding_version AND
    new.payload_digest IS old.payload_digest AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='cutover_receipt' AND m.address_a=old.origin_id AND m.address_b=old.table_name AND m.address_c=old.local_key AND m.address_d='' AND new.payload IS CAST(m.marker AS BLOB)))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_cutover_receipt_insert BEFORE INSERT ON cutover_receipts
WHEN EXISTS(SELECT 1 FROM cutover_receipts c JOIN erasure_retained_redactions m
    ON m.copy_kind='cutover_receipt' AND m.address_a=c.origin_id AND m.address_b=c.table_name AND m.address_c=c.local_key AND m.address_d='' WHERE c.rowid=new.rowid OR
    c.origin_id=new.origin_id AND c.table_name=new.table_name AND c.local_key=new.local_key)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER cutover_decisions_immutable;
CREATE TRIGGER cutover_decisions_immutable BEFORE UPDATE ON cutover_decisions WHEN NOT (
    new.rowid IS old.rowid AND
    new.run_id IS old.run_id AND
    new.source_id IS old.source_id AND
    new.kind IS old.kind AND
    new.local_key IS old.local_key AND
    new.source_revision IS old.source_revision AND
    new.target_key IS old.target_key AND
    new.target_revision IS old.target_revision AND
    new.encoding_version IS old.encoding_version AND
    new.payload_digest IS old.payload_digest AND
    EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='cutover_decision' AND m.address_a=old.run_id AND m.address_b=old.source_id AND m.address_c=old.kind AND m.address_d=old.local_key AND new.payload IS CAST(m.marker AS BLOB)))
BEGIN SELECT RAISE(ABORT,'retained copy requires matching payload redaction'); END;
CREATE TRIGGER erased_retained_cutover_decision_insert BEFORE INSERT ON cutover_decisions
WHEN EXISTS(SELECT 1 FROM cutover_decisions c JOIN erasure_retained_redactions m
    ON m.copy_kind='cutover_decision' AND m.address_a=c.run_id AND m.address_b=c.source_id AND m.address_c=c.kind AND m.address_d=c.local_key WHERE c.rowid=new.rowid OR
    c.run_id=new.run_id AND c.source_id=new.source_id AND c.kind=new.kind AND c.local_key=new.local_key)
BEGIN SELECT RAISE(ABORT,'erased retained copy cannot be replaced'); END;

DROP TRIGGER consolidation_candidate_once;
CREATE TRIGGER consolidation_candidate_once BEFORE UPDATE OF candidate,candidate_digest ON consolidation_plans
WHEN NOT EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_plan' AND m.address_a=old.principal AND m.address_b=old.consolidation_id AND m.address_c='' AND m.address_d='')
    AND (OLD.candidate IS NOT NULL OR NEW.candidate IS NULL OR NEW.candidate_digest IS NULL)
BEGIN SELECT RAISE(ABORT,'consolidation stage is immutable'); END;

DROP TRIGGER consolidation_application_once;
CREATE TRIGGER consolidation_application_once BEFORE UPDATE OF application_command,application ON consolidation_plans
WHEN NOT EXISTS(SELECT 1 FROM erasure_retained_redactions m WHERE m.copy_kind='consolidation_plan' AND m.address_a=old.principal AND m.address_b=old.consolidation_id AND m.address_c='' AND m.address_d='')
    AND (OLD.application IS NOT NULL OR NEW.application IS NULL OR NEW.application_command IS NULL)
BEGIN SELECT RAISE(ABORT,'consolidation stage is immutable'); END;
