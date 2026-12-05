CREATE TABLE knowledge_rebuild_plans (
 principal TEXT NOT NULL,
 command_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 selector TEXT NOT NULL CHECK(length(selector)<=2048),
 target_id TEXT NOT NULL,
 target_revision INTEGER NOT NULL CHECK(target_revision BETWEEN 1 AND 1024),
 plan TEXT NOT NULL CHECK(length(CAST(plan AS BLOB))<=32768),
 job_id TEXT NOT NULL UNIQUE,
 plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64),
 proposal_revision INTEGER,
 proposal_recorded INTEGER,
 PRIMARY KEY(principal,command_id),
 CHECK((proposal_revision IS NULL)=(proposal_recorded IS NULL)),
 FOREIGN KEY(target_id,target_revision) REFERENCES knowledge_versions(knowledge_id,revision)
);
CREATE TRIGGER knowledge_rebuild_plan_quota BEFORE INSERT ON knowledge_rebuild_plans BEGIN
 SELECT CASE WHEN (SELECT count(*) FROM knowledge_rebuild_plans)>=10000 OR
 (SELECT count(*) FROM knowledge_rebuild_plans WHERE principal=NEW.principal)>=1000
 THEN RAISE(ABORT,'Knowledge rebuild plan quota') END;
END;

CREATE TRIGGER knowledge_rebuild_plan_immutable BEFORE UPDATE OF principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest ON knowledge_rebuild_plans BEGIN
 SELECT RAISE(ABORT,'Knowledge rebuild plan is immutable');
END;
CREATE TRIGGER knowledge_rebuild_receipt_once BEFORE UPDATE OF proposal_revision,proposal_recorded ON knowledge_rebuild_plans WHEN OLD.proposal_revision IS NOT NULL OR NEW.proposal_revision IS NULL OR NEW.proposal_revision != OLD.target_revision+1 OR NEW.proposal_recorded IS NULL BEGIN
 SELECT RAISE(ABORT,'Knowledge rebuild receipt is immutable');
END;
CREATE TRIGGER knowledge_rebuild_plan_retained BEFORE DELETE ON knowledge_rebuild_plans BEGIN
 SELECT RAISE(ABORT,'Knowledge rebuild plan is retained');
END;
