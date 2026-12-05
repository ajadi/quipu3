-- TASK-101: no legacy time backfill or widening of atom history.
CREATE TABLE temporal_assertions (
    timeline_id TEXT PRIMARY KEY NOT NULL REFERENCES assertions(assertion_id),
    root_evidence_id TEXT NOT NULL REFERENCES evidence_records(evidence_id),
    current_revision INTEGER NOT NULL CHECK(current_revision BETWEEN 1 AND 1024)
) STRICT;
CREATE TRIGGER temporal_assertions_identity BEFORE UPDATE OF timeline_id,root_evidence_id ON temporal_assertions BEGIN
    SELECT RAISE(ABORT,'temporal identity is immutable');
END;

CREATE TABLE temporal_frames (
    timeline_id TEXT NOT NULL REFERENCES temporal_assertions(timeline_id),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    change_kind TEXT NOT NULL CHECK(change_kind IN ('initial','correction','world_change','addition')),
    arrival TEXT NOT NULL CHECK(arrival IN ('unspecified','late')),
    target_segment_id TEXT,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY(timeline_id,revision),
    UNIQUE(timeline_id,command_id),
    CHECK((change_kind IN ('correction','world_change') AND length(target_segment_id)=36) OR
          (change_kind IN ('initial','addition') AND target_segment_id IS NULL))
) STRICT;
CREATE INDEX temporal_frames_recorded ON temporal_frames(timeline_id,recorded_at,revision);
CREATE TRIGGER temporal_frames_immutable BEFORE UPDATE ON temporal_frames BEGIN
    SELECT RAISE(ABORT,'temporal history is immutable');
END;
CREATE TRIGGER temporal_frames_required BEFORE DELETE ON temporal_frames BEGIN
    SELECT RAISE(ABORT,'temporal history requires an explicit retention policy');
END;

CREATE TABLE temporal_segments (
    timeline_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    segment_id TEXT NOT NULL CHECK(length(segment_id)=36),
    ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 63),
    assertion_id TEXT NOT NULL,
    assertion_version INTEGER NOT NULL,
    valid_from INTEGER,
    valid_until INTEGER,
    review_due INTEGER,
    PRIMARY KEY(timeline_id,revision,segment_id),
    UNIQUE(timeline_id,revision,ordinal),
    FOREIGN KEY(timeline_id,revision) REFERENCES temporal_frames(timeline_id,revision),
    FOREIGN KEY(assertion_id,assertion_version) REFERENCES assertion_versions(assertion_id,version),
    CHECK(valid_from IS NULL OR valid_until IS NULL OR valid_from<valid_until)
) STRICT;
CREATE TRIGGER temporal_segments_immutable BEFORE UPDATE ON temporal_segments BEGIN
    SELECT RAISE(ABORT,'temporal segments are immutable');
END;
CREATE TRIGGER temporal_segments_required BEFORE DELETE ON temporal_segments BEGIN
    SELECT RAISE(ABORT,'temporal history requires an explicit retention policy');
END;

-- The deadline itself is durable pending work. A dispatch receipt survives
-- maintenance result cleanup and never means that the proposition was verified.
CREATE TABLE temporal_reviews (
    timeline_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    segment_id TEXT NOT NULL,
    due_at INTEGER NOT NULL,
    job_id TEXT CHECK(job_id IS NULL OR length(job_id)=36),
    dispatch_fingerprint TEXT CHECK(dispatch_fingerprint IS NULL OR length(dispatch_fingerprint)=64),
    PRIMARY KEY(timeline_id,revision,segment_id),
    FOREIGN KEY(timeline_id,revision,segment_id) REFERENCES temporal_segments(timeline_id,revision,segment_id),
    CHECK((job_id IS NULL AND dispatch_fingerprint IS NULL) OR (job_id IS NOT NULL AND dispatch_fingerprint IS NOT NULL))
) STRICT;
CREATE INDEX temporal_reviews_due ON temporal_reviews(due_at) WHERE job_id IS NULL;
CREATE TRIGGER temporal_reviews_identity BEFORE UPDATE OF timeline_id,revision,segment_id,due_at ON temporal_reviews BEGIN
    SELECT RAISE(ABORT,'review identity is immutable');
END;
CREATE TRIGGER temporal_reviews_dispatched BEFORE UPDATE ON temporal_reviews WHEN old.job_id IS NOT NULL BEGIN
    SELECT RAISE(ABORT,'review dispatch receipt is immutable');
END;
