-- Normalize the references of previously admitted immutable effects without
-- changing their payload bytes. Future rows inherit the effect's transaction
-- and WritePolicy admission. Erasure discovery reads only the materialized table.
CREATE VIEW memory_effect_reference_values AS
    SELECT receipt_id, 'evidence' AS kind, receipt_id AS target_id, 1 AS revision
    FROM memory_policy_effects
    UNION
    SELECT e.receipt_id, json_extract(r.value,'$.kind'), json_extract(r.value,'$.id'), json_extract(r.value,'$.version')
    FROM memory_policy_effects e, json_each(e.effect,'$.sources') r WHERE json_type(e.effect,'$.sources')='array'
    UNION
    SELECT e.receipt_id, json_extract(r.value,'$.kind'), json_extract(r.value,'$.id'), json_extract(r.value,'$.version')
    FROM memory_policy_effects e, json_each(e.effect,'$.classification.sources') r WHERE json_type(e.effect,'$.classification.sources')='array'
    UNION
    SELECT receipt_id, json_extract(effect,'$.classification.left.kind'), json_extract(effect,'$.classification.left.id'), json_extract(effect,'$.classification.left.version')
    FROM memory_policy_effects WHERE json_type(effect,'$.classification.left') IS NOT NULL
    UNION
    SELECT receipt_id, json_extract(effect,'$.classification.right.kind'), json_extract(effect,'$.classification.right.id'), json_extract(effect,'$.classification.right.version')
    FROM memory_policy_effects WHERE json_type(effect,'$.classification.right')='object'
        AND (json_extract(effect,'$.action')!='ignore' OR json_extract(effect,'$.classification.right.id')=json_extract(effect,'$.candidate_id'))
    UNION
    SELECT receipt_id, 'atom', json_extract(effect,'$.candidate_id'), json_extract(effect,'$.candidate_revision')
    FROM memory_policy_effects WHERE json_type(effect,'$.candidate_id') IS NOT NULL
    UNION
    SELECT receipt_id, 'atom', json_extract(effect,'$.relation_id'), 1
    FROM memory_policy_effects WHERE json_type(effect,'$.relation_id') IS NOT NULL
    UNION
    SELECT e.receipt_id, json_extract(r.value,'$.kind'), json_extract(r.value,'$.id'), json_extract(r.value,'$.version')
    FROM memory_policy_effects e, json_each(e.effect,'$.graph.sources') r WHERE json_type(e.effect,'$.graph.sources')='array'
    UNION
    SELECT e.receipt_id, json_extract(r.value,'$.kind'), json_extract(r.value,'$.id'), json_extract(r.value,'$.version')
    FROM memory_policy_effects e, json_each(e.effect,'$.graph.entities') r WHERE json_type(e.effect,'$.graph.entities')='array'
    UNION
    SELECT receipt_id, json_extract(effect,'$.graph.relation.kind'), json_extract(effect,'$.graph.relation.id'), json_extract(effect,'$.graph.relation.version')
    FROM memory_policy_effects WHERE json_type(effect,'$.graph.relation')='object';

CREATE TABLE memory_effect_references (
    receipt_id TEXT NOT NULL REFERENCES memory_policy_effects(receipt_id),
    kind TEXT NOT NULL CHECK(kind IN ('atom','evidence')),
    target_id TEXT NOT NULL CHECK(length(target_id)=36),
    revision INTEGER NOT NULL CHECK(revision>0 AND (kind!='evidence' OR revision=1)),
    PRIMARY KEY(receipt_id,kind,target_id,revision)
) STRICT;
CREATE INDEX memory_effect_reference_target ON memory_effect_references(kind,target_id,revision,receipt_id);
CREATE TRIGGER memory_effect_reference_insert_only BEFORE INSERT ON memory_effect_references
WHEN EXISTS(SELECT 1 FROM memory_effect_references WHERE receipt_id=new.receipt_id AND
    kind=new.kind AND target_id=new.target_id AND revision=new.revision) OR
    NOT EXISTS(SELECT 1 FROM memory_effect_reference_values WHERE receipt_id=new.receipt_id AND
    kind=new.kind AND target_id=new.target_id AND revision=new.revision) OR
    (SELECT count(*) FROM memory_effect_references WHERE receipt_id=new.receipt_id)>=256
BEGIN SELECT RAISE(ABORT,'memory effect reference is unbound or excessive'); END;
CREATE TRIGGER memory_effect_reference_immutable BEFORE UPDATE ON memory_effect_references
BEGIN SELECT RAISE(ABORT,'memory effect reference is immutable'); END;
CREATE TRIGGER memory_effect_reference_retained BEFORE DELETE ON memory_effect_references
BEGIN SELECT RAISE(ABORT,'memory effect reference is retained'); END;

INSERT INTO memory_effect_references SELECT * FROM memory_effect_reference_values;

-- References constrain authority; only outputs carry a dependency into atoms.
-- In particular an ignored duplicate must not erase its independent candidate.
CREATE VIEW memory_effect_output_values AS
    SELECT receipt_id, json_extract(effect,'$.candidate_id') AS atom_id,
        json_extract(effect,'$.candidate_revision') AS revision
    FROM memory_policy_effects WHERE json_type(effect,'$.candidate_id') IS NOT NULL
        AND json_extract(effect,'$.action')!='ignore'
    UNION
    SELECT receipt_id, json_extract(effect,'$.relation_id'), 1
    FROM memory_policy_effects WHERE json_type(effect,'$.relation_id') IS NOT NULL
    UNION
    SELECT e.receipt_id, json_extract(r.value,'$.id'), json_extract(r.value,'$.version')
    FROM memory_policy_effects e, json_each(e.effect,'$.graph.entities') r
    WHERE json_type(e.effect,'$.graph.entities')='array'
        AND EXISTS(SELECT 1 FROM events creation
            WHERE creation.atom_id=json_extract(r.value,'$.id')
                AND creation.atom_revision=1 AND creation.kind='created' AND creation.payload_version=1
                AND json_extract(creation.payload,'$.provenance.source_act')='memory_policy/entity-v1'
                AND json_extract(creation.payload,'$.provenance.reference')=e.receipt_id)
    UNION
    SELECT receipt_id, json_extract(effect,'$.graph.relation.id'), json_extract(effect,'$.graph.relation.version')
    FROM memory_policy_effects WHERE json_type(effect,'$.graph.relation')='object';
CREATE TABLE memory_effect_outputs (
    receipt_id TEXT NOT NULL REFERENCES memory_policy_effects(receipt_id),
    atom_id TEXT NOT NULL CHECK(length(atom_id)=36),
    revision INTEGER NOT NULL CHECK(revision>0),
    PRIMARY KEY(receipt_id,atom_id,revision)
) STRICT;
CREATE TRIGGER memory_effect_output_insert_only BEFORE INSERT ON memory_effect_outputs
WHEN EXISTS(SELECT 1 FROM memory_effect_outputs WHERE receipt_id=new.receipt_id AND
    atom_id=new.atom_id AND revision=new.revision) OR
    NOT EXISTS(SELECT 1 FROM memory_effect_output_values WHERE receipt_id=new.receipt_id AND
    atom_id=new.atom_id AND revision=new.revision) OR
    NOT EXISTS(SELECT 1 FROM memory_effect_references WHERE receipt_id=new.receipt_id AND
    kind='atom' AND target_id=new.atom_id AND revision=new.revision) OR
    (SELECT count(*) FROM memory_effect_outputs WHERE receipt_id=new.receipt_id)>=256
BEGIN SELECT RAISE(ABORT,'memory effect output is unbound or excessive'); END;
CREATE TRIGGER memory_effect_output_immutable BEFORE UPDATE ON memory_effect_outputs
BEGIN SELECT RAISE(ABORT,'memory effect output is immutable'); END;
CREATE TRIGGER memory_effect_output_retained BEFORE DELETE ON memory_effect_outputs
BEGIN SELECT RAISE(ABORT,'memory effect output is retained'); END;
INSERT INTO memory_effect_outputs SELECT * FROM memory_effect_output_values;
CREATE TRIGGER memory_effect_reference_publish AFTER INSERT ON memory_policy_effects
BEGIN
    INSERT INTO memory_effect_references
    SELECT * FROM memory_effect_reference_values WHERE receipt_id=new.receipt_id;
    INSERT INTO memory_effect_outputs
    SELECT * FROM memory_effect_output_values WHERE receipt_id=new.receipt_id;
END;
