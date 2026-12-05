-- TASK-110: bounded, owner-scoped maintenance work. No producer or handler is
-- activated by this migration. Result space is reserved at admission.
CREATE TABLE maintenance_jobs (
    job_id TEXT PRIMARY KEY NOT NULL CHECK(length(job_id)=36),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    selector TEXT NOT NULL CHECK(json_valid(selector) AND json_type(selector)='object' AND length(CAST(selector AS BLOB))<=2048),
    scopes TEXT NOT NULL CHECK(json_valid(scopes) AND json_type(scopes)='array' AND length(CAST(scopes AS BLOB))<=2048),
    handler TEXT NOT NULL CHECK(length(handler) BETWEEN 1 AND 128),
    handler_version INTEGER NOT NULL CHECK(handler_version BETWEEN 1 AND 65535),
    idempotency_key TEXT NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 128),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    sources TEXT NOT NULL CHECK(json_valid(sources) AND json_type(sources)='array' AND length(CAST(sources AS BLOB))<=4096),
    dependency_token TEXT NOT NULL CHECK(length(CAST(dependency_token AS BLOB))<=1024),
    input TEXT NOT NULL CHECK(json_valid(input) AND length(CAST(input AS BLOB)) BETWEEN 2 AND 32768),
    priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 3),
    state TEXT NOT NULL CHECK(state IN ('pending','running','succeeded','cancelled','failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
    created_at INTEGER NOT NULL,
    eligible_at INTEGER NOT NULL,
    lease_until INTEGER,
    lease_token TEXT CHECK(lease_token IS NULL OR length(lease_token)=36),
    result TEXT CHECK(result IS NULL OR (json_valid(result) AND length(CAST(result AS BLOB))<=32768)),
    terminal_code TEXT CHECK(terminal_code IS NULL OR terminal_code IN ('cancelled','stale','retry_exhausted','handler_failed')),
    finished_at INTEGER,
    accounted_bytes INTEGER NOT NULL CHECK(accounted_bytes BETWEEN 32768 AND 98304),
    UNIQUE(principal,handler,handler_version,idempotency_key),
    CHECK((state='running' AND lease_until IS NOT NULL AND lease_token IS NOT NULL AND finished_at IS NULL) OR
          (state='pending' AND lease_until IS NULL AND lease_token IS NULL AND finished_at IS NULL) OR
          (state IN ('succeeded','cancelled','failed') AND lease_until IS NULL AND lease_token IS NULL AND finished_at IS NOT NULL)),
    CHECK((state='succeeded' AND result IS NOT NULL AND terminal_code IS NULL) OR
          (state IN ('cancelled','failed') AND result IS NULL AND terminal_code IS NOT NULL) OR
          (state IN ('pending','running') AND result IS NULL AND terminal_code IS NULL))
) STRICT;
CREATE INDEX maintenance_jobs_claim ON maintenance_jobs(state,eligible_at,priority,created_at);
CREATE INDEX maintenance_jobs_owner ON maintenance_jobs(principal,created_at);
CREATE INDEX maintenance_jobs_cleanup ON maintenance_jobs(state,finished_at);
CREATE TRIGGER maintenance_jobs_identity BEFORE UPDATE OF job_id,principal,selector,scopes,handler,handler_version,idempotency_key,fingerprint,sources,dependency_token,input,priority,created_at,accounted_bytes
ON maintenance_jobs BEGIN
    SELECT RAISE(ABORT,'maintenance job identity is immutable');
END;
CREATE TRIGGER maintenance_jobs_terminal BEFORE UPDATE ON maintenance_jobs
WHEN old.state IN ('succeeded','cancelled','failed') BEGIN
    SELECT RAISE(ABORT,'terminal maintenance job is immutable');
END;
CREATE TRIGGER maintenance_jobs_delete_active BEFORE DELETE ON maintenance_jobs
WHEN old.state IN ('pending','running') BEGIN
    SELECT RAISE(ABORT,'active maintenance job cannot be deleted');
END;
