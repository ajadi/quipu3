-- Forward-only lifecycle gates; schema58 history and scrubbed copies survive.
DROP TRIGGER procedure_version_insert;
CREATE TRIGGER procedure_version_insert BEFORE INSERT ON procedure_versions
WHEN EXISTS(SELECT 1 FROM procedure_versions WHERE candidate_id=NEW.candidate_id AND revision=NEW.revision)
    OR NOT EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id AND head_revision=NEW.revision-1)
    OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='procedure' AND object_id=NEW.candidate_id)
    OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=NEW.candidate_id)
    OR json_extract(NEW.payload,'$.version') IS NOT 1
    OR COALESCE(json_extract(NEW.payload,'$.state'),'') NOT IN ('candidate','approved','review','withdrawn')
    OR COALESCE(json_extract(NEW.payload,'$.verification'),'') NOT IN ('passed','failed','inconclusive')
    OR (NEW.revision=1 AND json_extract(NEW.payload,'$.state') IS NOT 'candidate')
    OR (NEW.revision>1 AND NOT EXISTS(
        SELECT 1 FROM procedure_versions p WHERE p.candidate_id=NEW.candidate_id AND p.revision=NEW.revision-1
        AND json_extract(p.payload,'$.state') IN ('candidate','approved','review')
        AND json_extract(NEW.payload,'$.body.environment.project') IS json_extract(p.payload,'$.body.environment.project')
        AND (json_extract(NEW.payload,'$.state')='candidate' OR (
            json_extract(NEW.payload,'$.body') IS json_extract(p.payload,'$.body')
            AND json_extract(NEW.payload,'$.verification') IS json_extract(p.payload,'$.verification')
            AND ((json_extract(p.payload,'$.state') IN ('candidate','review') AND json_extract(NEW.payload,'$.state')='approved' AND json_extract(NEW.payload,'$.verification')='passed')
                OR (json_extract(p.payload,'$.state') IN ('candidate','approved') AND json_extract(NEW.payload,'$.state')='review')
                OR json_extract(NEW.payload,'$.state')='withdrawn')))))
BEGIN SELECT RAISE(ABORT,'procedure version requires an exact valid lifecycle transition'); END;

CREATE TRIGGER procedure_lifecycle_dependencies BEFORE UPDATE ON procedure_records
WHEN (SELECT json_extract(payload,'$.state') FROM procedure_versions WHERE candidate_id=NEW.candidate_id AND revision=NEW.head_revision)!='candidate'
    AND (EXISTS(SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=NEW.head_revision
                EXCEPT SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=OLD.head_revision)
        OR EXISTS(SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=OLD.head_revision
                EXCEPT SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies WHERE candidate_id=NEW.candidate_id AND revision=NEW.head_revision))
BEGIN SELECT RAISE(ABORT,'procedure decision must retain exact dependencies'); END;
