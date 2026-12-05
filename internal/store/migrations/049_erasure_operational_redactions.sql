-- TASK-105 S3d: payload-only redaction, preserving operational identities and
-- State history/checkpoint metadata. State copies resolve through sealed edges;
-- immutable composite identities remain valid across physical SQLite compaction.
CREATE VIEW erasure_operational_copies(receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,project_scope,entity_kind,entity_id) AS
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'memory_candidate',m.atom_id,1,NULL,NULL,NULL
FROM erasure_objects o JOIN memory_policy_candidates m ON o.object_kind='memory_candidate' AND o.object_revision=1 AND m.atom_id=o.object_id
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'memory_effect',m.receipt_id,1,NULL,NULL,NULL
FROM erasure_objects o JOIN memory_policy_effects m ON o.object_kind='memory_effect' AND o.object_revision=1 AND m.receipt_id=o.object_id
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'maintenance_job',j.job_id,1,NULL,NULL,NULL
FROM erasure_objects o JOIN maintenance_jobs j ON o.object_kind='maintenance_job' AND o.object_revision=1 AND j.job_id=o.object_id
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'state_projection',o.object_id,p.revision,p.project_scope,p.kind,p.entity_id
FROM erasure_objects o JOIN erasure_edges e ON e.receipt_id=o.receipt_id AND e.child_kind=o.object_kind
    AND e.child_id=o.object_id AND e.child_revision=o.object_revision AND e.parent_kind='state_effect'
JOIN state_effects s ON s.receipt_id=e.parent_id AND s.sequence=e.parent_revision AND s.outcome='accepted'
JOIN state_projection p ON p.project_scope=s.project_scope AND p.kind=s.kind AND p.entity_id=s.entity_id
    AND p.source_sequence=s.sequence AND p.revision=s.revision
WHERE o.object_kind='state_projection' AND o.object_revision=p.revision
UNION ALL
SELECT o.receipt_id,o.object_kind,o.object_id,o.object_revision,'state_view',o.object_id,v.horizon_sequence,v.project_scope,v.kind,v.entity_id
FROM erasure_objects o JOIN erasure_edges e ON e.receipt_id=o.receipt_id AND e.child_kind=o.object_kind
    AND e.child_id=o.object_id AND e.child_revision=o.object_revision AND e.parent_kind='state_effect'
JOIN state_effects s ON s.receipt_id=e.parent_id AND s.sequence=e.parent_revision AND s.outcome='accepted'
JOIN state_retention_views v ON v.project_scope=s.project_scope AND v.kind=s.kind AND v.entity_id=s.entity_id
    AND v.source_sequence=s.sequence AND v.revision=s.revision
WHERE o.object_kind='state_view' AND o.object_revision=v.horizon_sequence;

CREATE TABLE erasure_operational_redactions (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id),
    object_kind TEXT NOT NULL CHECK(object_kind IN ('memory_candidate','memory_effect','maintenance_job','state_projection','state_view')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    copy_kind TEXT NOT NULL CHECK(copy_kind=object_kind),
    copy_id TEXT NOT NULL CHECK(copy_id=object_id),
    copy_revision INTEGER NOT NULL CHECK(copy_revision=object_revision),
    payload_bytes INTEGER NOT NULL CHECK(payload_bytes BETWEEN 0 AND 131072),
    redacted_at INTEGER NOT NULL CHECK(redacted_at>0),
    marker TEXT GENERATED ALWAYS AS (json_object('type','quipu.erasure-redaction/1','receipt_id',receipt_id)) STORED,
    PRIMARY KEY(copy_kind,copy_id,copy_revision),
    FOREIGN KEY(receipt_id,object_kind,object_id,object_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_operational_redaction_insert BEFORE INSERT ON erasure_operational_redactions
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE copy_kind=new.copy_kind AND copy_id=new.copy_id AND copy_revision=new.copy_revision) OR
    NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id AND recorded_at<=new.redacted_at) OR
    NOT EXISTS(SELECT 1 FROM erasure_operational_copies c WHERE c.receipt_id=new.receipt_id AND c.object_kind=new.object_kind
        AND c.object_id=new.object_id AND c.object_revision=new.object_revision AND c.copy_kind=new.copy_kind
        AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision) OR NOT (
    new.copy_kind='memory_candidate' AND EXISTS(SELECT 1 FROM memory_policy_candidates WHERE atom_id=new.copy_id
        AND length(CAST(candidate AS BLOB))=new.payload_bytes) OR
    new.copy_kind='memory_effect' AND EXISTS(SELECT 1 FROM memory_policy_effects WHERE receipt_id=new.copy_id
        AND length(CAST(effect AS BLOB))=new.payload_bytes) OR
    new.copy_kind='maintenance_job' AND EXISTS(SELECT 1 FROM maintenance_jobs WHERE job_id=new.copy_id
        AND length(CAST(input AS BLOB))+coalesce(length(CAST(result AS BLOB)),0)=new.payload_bytes) OR
    new.copy_kind='state_projection' AND EXISTS(SELECT 1 FROM erasure_operational_copies c JOIN state_projection p
        ON p.project_scope=c.project_scope AND p.kind=c.entity_kind AND p.entity_id=c.entity_id AND p.revision=c.copy_revision
        WHERE c.receipt_id=new.receipt_id AND c.copy_kind=new.copy_kind AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision
        AND length(CAST(p.status AS BLOB))+length(CAST(p.detail AS BLOB))=new.payload_bytes) OR
    new.copy_kind='state_view' AND EXISTS(SELECT 1 FROM erasure_operational_copies c JOIN state_retention_views v
        ON v.project_scope=c.project_scope AND v.kind=c.entity_kind AND v.entity_id=c.entity_id AND v.horizon_sequence=c.copy_revision
        WHERE c.receipt_id=new.receipt_id AND c.copy_kind=new.copy_kind AND c.copy_id=new.copy_id AND c.copy_revision=new.copy_revision
        AND length(CAST(v.payload AS BLOB))=new.payload_bytes))
BEGIN SELECT RAISE(ABORT,'operational redaction requires a sealed matching copy'); END;
CREATE TRIGGER erasure_operational_redaction_immutable BEFORE UPDATE ON erasure_operational_redactions
BEGIN SELECT RAISE(ABORT,'operational redaction markers are immutable'); END;
CREATE TRIGGER erasure_operational_redaction_required BEFORE DELETE ON erasure_operational_redactions
BEGIN SELECT RAISE(ABORT,'operational redaction markers are retained'); END;
-- REPLACE can delete a conflicting row without DELETE triggers. Guard explicit
-- rowid collisions against live sealed rows, keeping canonical addresses stable.
CREATE TRIGGER erasure_operational_redaction_rowid_insert BEFORE INSERT ON erasure_operational_redactions
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;

CREATE TRIGGER erased_memory_candidate_rowid_insert BEFORE INSERT ON memory_policy_candidates
WHEN EXISTS(SELECT 1 FROM memory_policy_candidates c JOIN erasure_operational_redactions m
    ON m.copy_kind='memory_candidate' AND m.copy_id=c.atom_id WHERE c.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;
CREATE TRIGGER erased_memory_effect_rowid_insert BEFORE INSERT ON memory_policy_effects
WHEN EXISTS(SELECT 1 FROM memory_policy_effects e JOIN erasure_operational_redactions m
    ON m.copy_kind='memory_effect' AND m.copy_id=e.receipt_id WHERE e.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;

DROP TRIGGER memory_policy_candidates_no_update;
CREATE TRIGGER memory_policy_candidates_no_update BEFORE UPDATE ON memory_policy_candidates WHEN NOT (
    new.rowid=old.rowid AND new.atom_id=old.atom_id AND new.receipt_id=old.receipt_id AND new.source_references=old.source_references AND
    EXISTS(SELECT 1 FROM erasure_operational_redactions m WHERE m.copy_kind='memory_candidate' AND m.copy_id=old.atom_id AND new.candidate=m.marker))
BEGIN SELECT RAISE(ABORT,'memory candidate requires matching payload redaction'); END;
DROP TRIGGER memory_policy_effects_no_update;
CREATE TRIGGER memory_policy_effects_no_update BEFORE UPDATE ON memory_policy_effects WHEN NOT (
    new.rowid=old.rowid AND new.receipt_id=old.receipt_id AND new.applied_at=old.applied_at AND
    EXISTS(SELECT 1 FROM erasure_operational_redactions m WHERE m.copy_kind='memory_effect' AND m.copy_id=old.receipt_id AND new.effect=m.marker))
BEGIN SELECT RAISE(ABORT,'memory effect requires matching payload redaction'); END;

-- Every non-payload job field, including null/lease/terminal state, is frozen by
-- its first seal. Existing lifecycle updates remain allowed for unsealed jobs.
CREATE VIEW erasure_maintenance_redaction_updates AS
SELECT j.job_id,m.marker FROM maintenance_jobs j JOIN erasure_operational_redactions m ON m.copy_kind='maintenance_job' AND m.copy_id=j.job_id;
DROP TRIGGER maintenance_jobs_identity;
CREATE TRIGGER maintenance_jobs_identity BEFORE UPDATE OF job_id,principal,selector,scopes,handler,handler_version,idempotency_key,fingerprint,sources,dependency_token,input,priority,created_at,accounted_bytes
ON maintenance_jobs WHEN NOT EXISTS(SELECT 1 FROM erasure_maintenance_redaction_updates WHERE job_id=old.job_id AND new.input=marker)
BEGIN SELECT RAISE(ABORT,'maintenance job identity is immutable'); END;
DROP TRIGGER maintenance_jobs_terminal;
CREATE TRIGGER maintenance_jobs_terminal BEFORE UPDATE ON maintenance_jobs WHEN old.state IN ('succeeded','cancelled','failed') AND
    NOT EXISTS(SELECT 1 FROM erasure_maintenance_redaction_updates WHERE job_id=old.job_id AND new.input=marker)
BEGIN SELECT RAISE(ABORT,'terminal maintenance job is immutable'); END;
CREATE TRIGGER erased_maintenance_job_update BEFORE UPDATE ON maintenance_jobs
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE copy_kind='maintenance_job' AND copy_id=old.job_id) AND NOT (
    new.rowid=old.rowid AND new.job_id=old.job_id AND new.principal=old.principal AND new.selector=old.selector AND new.scopes=old.scopes AND
    new.handler=old.handler AND new.handler_version=old.handler_version AND new.idempotency_key=old.idempotency_key AND new.fingerprint=old.fingerprint AND
    new.sources=old.sources AND new.dependency_token=old.dependency_token AND new.priority=old.priority AND new.state=old.state AND
    new.attempts=old.attempts AND new.created_at=old.created_at AND new.eligible_at=old.eligible_at AND new.lease_until IS old.lease_until AND
    new.lease_token IS old.lease_token AND new.terminal_code IS old.terminal_code AND new.finished_at IS old.finished_at AND new.accounted_bytes=old.accounted_bytes AND
    EXISTS(SELECT 1 FROM erasure_operational_redactions m WHERE m.copy_kind='maintenance_job' AND m.copy_id=old.job_id
        AND new.input=m.marker AND new.result IS CASE WHEN old.result IS NOT NULL THEN m.marker END))
BEGIN SELECT RAISE(ABORT,'erased job retains only its sealed payload and metadata'); END;
CREATE TRIGGER erased_maintenance_job_insert BEFORE INSERT ON maintenance_jobs
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE copy_kind='maintenance_job' AND copy_id=new.job_id) OR
    EXISTS(SELECT 1 FROM maintenance_jobs j JOIN erasure_operational_redactions m
        ON m.copy_kind='maintenance_job' AND m.copy_id=j.job_id
        WHERE j.principal=new.principal AND j.handler=new.handler AND j.handler_version=new.handler_version
        AND j.idempotency_key=new.idempotency_key)
BEGIN SELECT RAISE(ABORT,'erased maintenance job cannot be resurrected'); END;
CREATE TRIGGER erased_maintenance_job_rowid_insert BEFORE INSERT ON maintenance_jobs
WHEN EXISTS(SELECT 1 FROM maintenance_jobs j JOIN erasure_operational_redactions m
    ON m.copy_kind='maintenance_job' AND m.copy_id=j.job_id WHERE j.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;
CREATE TRIGGER erased_maintenance_job_delete BEFORE DELETE ON maintenance_jobs
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE copy_kind='maintenance_job' AND copy_id=old.job_id)
BEGIN SELECT RAISE(ABORT,'erased maintenance job metadata is retained'); END;

CREATE TRIGGER erased_state_projection_update BEFORE UPDATE ON state_projection
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
    WHERE m.copy_kind='state_projection' AND c.project_scope=old.project_scope AND c.entity_kind=old.kind AND c.entity_id=old.entity_id) AND NOT (
    new.rowid=old.rowid AND new.project_scope=old.project_scope AND new.kind=old.kind AND new.entity_id=old.entity_id AND
    new.revision=old.revision AND new.source_sequence=old.source_sequence AND new.updated_at=old.updated_at AND
    EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
        WHERE m.copy_kind='state_projection' AND c.project_scope=old.project_scope AND c.entity_kind=old.kind AND c.entity_id=old.entity_id
        AND m.copy_revision=old.revision AND new.status=m.marker AND new.detail=m.marker))
BEGIN SELECT RAISE(ABORT,'erased State projection metadata is retained'); END;
CREATE TRIGGER erased_state_projection_insert BEFORE INSERT ON state_projection
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
    WHERE m.copy_kind='state_projection' AND c.project_scope=new.project_scope AND c.entity_kind=new.kind AND c.entity_id=new.entity_id)
BEGIN SELECT RAISE(ABORT,'erased State projection cannot be resurrected'); END;
CREATE TRIGGER erased_state_projection_rowid_insert BEFORE INSERT ON state_projection
WHEN EXISTS(SELECT 1 FROM state_projection p JOIN erasure_operational_copies c
    ON c.copy_kind='state_projection' AND c.project_scope=p.project_scope AND c.entity_kind=p.kind
    AND c.entity_id=p.entity_id AND c.copy_revision=p.revision
    JOIN erasure_operational_redactions m USING(copy_kind,copy_id,copy_revision) WHERE p.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;
CREATE TRIGGER erased_state_projection_delete BEFORE DELETE ON state_projection
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
    WHERE m.copy_kind='state_projection' AND c.project_scope=old.project_scope AND c.entity_kind=old.kind AND c.entity_id=old.entity_id)
BEGIN SELECT RAISE(ABORT,'erased State projection metadata is retained'); END;

DROP TRIGGER state_retention_view_immutable;
CREATE TRIGGER state_retention_view_immutable BEFORE UPDATE ON state_retention_views WHEN NOT (
    new.rowid=old.rowid AND new.horizon_sequence=old.horizon_sequence AND new.project_scope=old.project_scope AND new.kind=old.kind AND new.entity_id=old.entity_id AND
    new.revision=old.revision AND new.source_sequence=old.source_sequence AND new.payload_hash=old.payload_hash AND
    EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
        WHERE m.copy_kind='state_view' AND c.project_scope=old.project_scope AND c.entity_kind=old.kind AND c.entity_id=old.entity_id
        AND m.copy_revision=old.horizon_sequence AND new.payload=m.marker))
BEGIN SELECT RAISE(ABORT,'State retention view requires matching payload redaction'); END;
CREATE TRIGGER erased_state_view_delete BEFORE DELETE ON state_retention_views
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
    WHERE m.copy_kind='state_view' AND c.project_scope=old.project_scope AND c.entity_kind=old.kind AND c.entity_id=old.entity_id
    AND m.copy_revision=old.horizon_sequence)
BEGIN SELECT RAISE(ABORT,'erased State view metadata is retained'); END;
CREATE TRIGGER erased_state_view_insert BEFORE INSERT ON state_retention_views
WHEN EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN erasure_operational_copies c USING(copy_kind,copy_id,copy_revision)
    WHERE m.copy_kind='state_view' AND c.project_scope=new.project_scope AND c.entity_kind=new.kind AND c.entity_id=new.entity_id
    AND m.copy_revision=new.horizon_sequence)
BEGIN SELECT RAISE(ABORT,'erased State view cannot be resurrected'); END;
CREATE TRIGGER erased_state_view_rowid_insert BEFORE INSERT ON state_retention_views
WHEN EXISTS(SELECT 1 FROM state_retention_views v JOIN erasure_operational_copies c
    ON c.copy_kind='state_view' AND c.project_scope=v.project_scope AND c.entity_kind=v.kind
    AND c.entity_id=v.entity_id AND c.copy_revision=v.horizon_sequence
    JOIN erasure_operational_redactions m USING(copy_kind,copy_id,copy_revision) WHERE v.rowid=new.rowid)
BEGIN SELECT RAISE(ABORT,'sealed operational row identity is retained'); END;
