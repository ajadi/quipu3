-- TASK-097: immutable lossless representations, separate from source Knowledge.
CREATE TABLE representations (
    representation_id TEXT PRIMARY KEY NOT NULL,
    knowledge_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
    actor TEXT NOT NULL CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(command_id=representation_id),
    fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    body TEXT NOT NULL CHECK(json_valid(body) AND json_type(body)='object' AND length(CAST(body AS BLOB)) BETWEEN 1 AND 131072),
    body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    UNIQUE(actor,command_id),
    FOREIGN KEY(knowledge_id,revision) REFERENCES knowledge_versions(knowledge_id,revision),
    CHECK(json_type(body,'$.selection_summary') IS 'array' AND json_type(body,'$.applicable_detail') IS 'array'),
    CHECK(json_array_length(body,'$.selection_summary') BETWEEN 1 AND 16),
    CHECK(json_array_length(body,'$.selection_summary')=json_array_length(body,'$.applicable_detail'))
) STRICT;
CREATE INDEX representations_knowledge ON representations(knowledge_id,revision,recorded_at,representation_id);
CREATE TABLE representation_derivations (
    representation_id TEXT PRIMARY KEY NOT NULL REFERENCES representations(representation_id),
    intent TEXT NOT NULL CHECK(json_valid(intent) AND json_type(intent)='object' AND length(CAST(intent AS BLOB)) BETWEEN 1 AND 16384),
    binding TEXT NOT NULL CHECK(json_valid(binding) AND json_type(binding)='object' AND length(CAST(binding AS BLOB)) BETWEEN 1 AND 32768),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    CHECK(json_type(binding,'$.sources') IS 'array' AND json_array_length(binding,'$.sources') BETWEEN 1 AND 16)
) STRICT;
CREATE TRIGGER representations_insert_only BEFORE INSERT ON representations
WHEN EXISTS(SELECT 1 FROM representations WHERE representation_id=new.representation_id) BEGIN
    SELECT RAISE(ABORT,'representations are immutable');
END;
CREATE TRIGGER representations_immutable BEFORE UPDATE ON representations BEGIN
    SELECT RAISE(ABORT,'representations are immutable');
END;
CREATE TRIGGER representations_required BEFORE DELETE ON representations BEGIN
    SELECT RAISE(ABORT,'representation history is retained');
END;
CREATE TRIGGER representation_derivations_insert_only BEFORE INSERT ON representation_derivations
WHEN EXISTS(SELECT 1 FROM representation_derivations WHERE representation_id=new.representation_id) BEGIN
    SELECT RAISE(ABORT,'representation witnesses are immutable');
END;
CREATE TRIGGER representation_derivations_immutable BEFORE UPDATE ON representation_derivations BEGIN
    SELECT RAISE(ABORT,'representation witnesses are immutable');
END;
CREATE TRIGGER representation_derivations_required BEFORE DELETE ON representation_derivations BEGIN
    SELECT RAISE(ABORT,'representation witnesses are retained');
END;
CREATE TRIGGER representation_derivations_binding BEFORE INSERT ON representation_derivations BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM representations r
      JOIN knowledge_versions k ON k.knowledge_id=r.knowledge_id AND k.revision=r.revision
      WHERE r.representation_id=new.representation_id AND r.binding_hash=new.binding_hash
      AND json_extract(new.binding,'$.receipt.representation_id')=r.representation_id
      AND json_extract(new.binding,'$.receipt.knowledge_id')=r.knowledge_id
      AND json_extract(new.binding,'$.receipt.revision')=r.revision
      AND json_extract(new.binding,'$.actor')=r.actor
      AND json_extract(new.binding,'$.fingerprint')=r.fingerprint
      AND json_extract(new.binding,'$.body_hash')=r.body_hash
      AND json_extract(new.binding,'$.knowledge_body_hash')=k.body_hash
      AND json_extract(new.binding,'$.sources_hash')=k.sources_hash
      AND json_extract(new.binding,'$.receipt.policy_id')='lossless-payload'
      AND json_extract(new.binding,'$.receipt.policy_version')='1'
      AND json_extract(new.intent,'$.principal')=r.actor
      AND json_extract(new.intent,'$.request.command_id')=r.command_id
      AND json_extract(new.intent,'$.request.knowledge_id')=r.knowledge_id
      AND json_extract(new.intent,'$.request.expected_revision')=r.revision
      AND json_extract(new.intent,'$.request.budget')=json_extract(new.binding,'$.budget')
      AND json_array_length(new.binding,'$.sources')=json_array_length(r.body,'$.selection_summary')
      AND json_array_length(new.binding,'$.sources')=(SELECT count(*) FROM knowledge_sources p
        WHERE p.knowledge_id=r.knowledge_id AND p.revision=r.revision)
      AND NOT EXISTS(SELECT 1 FROM json_each(new.binding,'$.sources') s
        WHERE NOT EXISTS(SELECT 1 FROM knowledge_sources p
          JOIN intake_events i ON i.receipt_id=p.evidence_id
          JOIN evidence_records e ON e.evidence_id=i.receipt_id
          WHERE p.knowledge_id=r.knowledge_id AND p.revision=r.revision
          AND p.assertion_id=json_extract(s.value,'$.reference.assertion_id')
          AND p.assertion_version=json_extract(s.value,'$.reference.assertion_version')
          AND p.evidence_id=json_extract(s.value,'$.reference.evidence_id')
          AND json_extract(s.value,'$.reference.evidence_version')=1
          AND i.fingerprint=json_extract(s.value,'$.envelope_hash')
          AND i.source_namespace=json_extract(s.value,'$.trusted_source')
          AND e.trusted_source=i.source_namespace
          AND p.role=json_extract(s.value,'$.reference.role')))
      AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=r.knowledge_id AND p.revision=r.revision
        AND NOT EXISTS(SELECT 1 FROM json_each(new.binding,'$.sources') s
          WHERE p.assertion_id=json_extract(s.value,'$.reference.assertion_id')
            AND p.assertion_version=json_extract(s.value,'$.reference.assertion_version')
            AND p.evidence_id=json_extract(s.value,'$.reference.evidence_id')
            AND p.role=json_extract(s.value,'$.reference.role')))
    ) THEN RAISE(ABORT,'representation witness mismatch') END;
END;
