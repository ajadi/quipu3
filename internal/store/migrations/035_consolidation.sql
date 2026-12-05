-- Retained workflow receipts outlive terminal maintenance queue cleanup.
CREATE TABLE consolidation_plans (
 principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 128),
 consolidation_id TEXT NOT NULL CHECK(length(consolidation_id) BETWEEN 1 AND 128),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
 selector TEXT NOT NULL CHECK(json_valid(selector) AND length(CAST(selector AS BLOB))<=2048),
 request TEXT NOT NULL CHECK(json_valid(request) AND length(CAST(request AS BLOB))<=32768),
 job_id TEXT NOT NULL UNIQUE CHECK(length(job_id)=36),
 plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64),
 candidate TEXT CHECK(candidate IS NULL OR (json_valid(candidate) AND length(CAST(candidate AS BLOB))<=32768)),
 candidate_digest TEXT CHECK(candidate_digest IS NULL OR length(candidate_digest)=64),
 application_command TEXT CHECK(application_command IS NULL OR length(application_command)=36),
 application TEXT CHECK(application IS NULL OR (json_valid(application) AND length(CAST(application AS BLOB))<=2048)),
 PRIMARY KEY(principal,consolidation_id),
 CHECK((candidate IS NULL)=(candidate_digest IS NULL)),
 CHECK((application IS NULL)=(application_command IS NULL)),
 CHECK(application IS NULL OR candidate IS NOT NULL)
) STRICT;
CREATE TRIGGER consolidation_quota BEFORE INSERT ON consolidation_plans BEGIN
 SELECT CASE WHEN (SELECT count(*) FROM consolidation_plans)>=10000 OR
 (SELECT count(*) FROM consolidation_plans WHERE principal=NEW.principal)>=1000
 THEN RAISE(ABORT,'consolidation capacity') END;
END;
CREATE TRIGGER consolidation_identity BEFORE UPDATE OF principal,consolidation_id,fingerprint,selector,request,job_id,plan_digest ON consolidation_plans BEGIN
 SELECT RAISE(ABORT,'consolidation identity is immutable');
END;
CREATE TRIGGER consolidation_candidate_once BEFORE UPDATE OF candidate,candidate_digest ON consolidation_plans
 WHEN OLD.candidate IS NOT NULL OR NEW.candidate IS NULL OR NEW.candidate_digest IS NULL BEGIN
 SELECT RAISE(ABORT,'consolidation candidate is immutable');
END;
CREATE TRIGGER consolidation_application_once BEFORE UPDATE OF application_command,application ON consolidation_plans
 WHEN OLD.application IS NOT NULL OR NEW.application IS NULL OR NEW.application_command IS NULL BEGIN
 SELECT RAISE(ABORT,'consolidation application is immutable');
END;
CREATE TRIGGER consolidation_required BEFORE DELETE ON consolidation_plans BEGIN
 SELECT RAISE(ABORT,'consolidation receipts require an explicit retention policy');
END;
