CREATE TABLE erasure_basis_maintenance_sources (
    job_id TEXT NOT NULL CHECK(length(job_id)=36),
    source_kind TEXT NOT NULL CHECK(source_kind IN ('atom','evidence','assertion','temporal','knowledge')),
    source_id TEXT NOT NULL CHECK(length(source_id)=36),
    source_revision INTEGER NOT NULL CHECK(source_revision>=1),
    PRIMARY KEY(job_id,source_kind,source_id,source_revision),
    FOREIGN KEY(job_id) REFERENCES maintenance_jobs(job_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX erasure_basis_maintenance_source_reverse
    ON erasure_basis_maintenance_sources(source_kind,source_id,source_revision,job_id);
CREATE TABLE erasure_basis_procedure_environment_sources (
    candidate_id TEXT NOT NULL CHECK(length(candidate_id)=36),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 32),
    project TEXT NOT NULL CHECK(length(CAST(project AS BLOB)) BETWEEN 9 AND 256),
    environment_revision INTEGER NOT NULL CHECK(environment_revision BETWEEN 1 AND 10000),
    PRIMARY KEY(candidate_id,revision),
    FOREIGN KEY(candidate_id,revision) REFERENCES procedure_versions(candidate_id,revision) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX erasure_basis_procedure_environment_reverse
    ON erasure_basis_procedure_environment_sources(project,environment_revision,candidate_id,revision);
