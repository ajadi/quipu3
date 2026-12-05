-- Preserve retained typed roots and their immutable history guards.
CREATE TEMP TABLE erasure_restore_roots_60_preserved AS SELECT target_kind,target_id,expected_revision,history_sequence FROM erasure_restore_roots;
DROP TRIGGER erasure_restore_root_insert;
DROP TRIGGER erasure_restore_root_update;
DROP TRIGGER erasure_restore_root_delete;
DROP TABLE erasure_restore_roots;
CREATE TABLE erasure_restore_roots (
    target_kind TEXT NOT NULL CHECK(target_kind IN ('atom','source_root','working_context','procedure')),
    target_id TEXT NOT NULL CHECK(length(target_id)=36),
    expected_revision INTEGER NOT NULL CHECK(expected_revision>0 AND (target_kind!='source_root' OR expected_revision<=1024) AND (target_kind!='procedure' OR expected_revision<=32)),
    history_sequence INTEGER NOT NULL REFERENCES erasure_restore_history(sequence),
    PRIMARY KEY(target_kind,target_id)
) STRICT;
INSERT INTO erasure_restore_roots SELECT * FROM erasure_restore_roots_60_preserved;
DROP TABLE erasure_restore_roots_60_preserved;
CREATE TRIGGER erasure_restore_root_insert BEFORE INSERT ON erasure_restore_roots BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind=NEW.target_kind AND target_id=NEW.target_id)
        OR EXISTS(SELECT 1 FROM erasure_restore_history h JOIN erasure_restore_audits a ON a.audit_id=h.audit_id WHERE h.sequence=NEW.history_sequence)
        OR NOT EXISTS(SELECT 1 FROM erasure_restore_history h,json_each(h.envelope,'$.receipt.targets') t
            WHERE h.sequence=NEW.history_sequence AND json_extract(t.value,'$.kind')=NEW.target_kind
            AND json_extract(t.value,'$.id')=NEW.target_id AND json_extract(t.value,'$.expected_revision')=NEW.expected_revision)
        THEN RAISE(ABORT,'restore root requires unsealed original history') END;
END;
CREATE TRIGGER erasure_restore_root_update BEFORE UPDATE ON erasure_restore_roots
BEGIN SELECT RAISE(ABORT,'restore roots are immutable'); END;
CREATE TRIGGER erasure_restore_root_delete BEFORE DELETE ON erasure_restore_roots
BEGIN SELECT RAISE(ABORT,'restore roots are retained'); END;

CREATE TABLE erasure_procedure_roots (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    candidate_id TEXT NOT NULL UNIQUE REFERENCES procedure_records(candidate_id),
    expected_revision INTEGER NOT NULL CHECK(expected_revision BETWEEN 1 AND 32),
    PRIMARY KEY(receipt_id,candidate_id)
) STRICT;
CREATE TRIGGER erasure_procedure_root_binding BEFORE INSERT ON erasure_procedure_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
    OR EXISTS(SELECT 1 FROM erasure_procedure_roots WHERE candidate_id=NEW.candidate_id)
    OR (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_procedure_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=NEW.receipt_id)>=32
    OR NOT EXISTS(SELECT 1 FROM procedure_records WHERE candidate_id=NEW.candidate_id AND head_revision=NEW.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure procedure root requires an unsealed current identity'); END;
CREATE TRIGGER erasure_procedure_root_update BEFORE UPDATE ON erasure_procedure_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are immutable'); END;
CREATE TRIGGER erasure_procedure_root_delete BEFORE DELETE ON erasure_procedure_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are retained'); END;
DROP TRIGGER erasure_working_context_root_binding;
CREATE TRIGGER erasure_working_context_root_binding BEFORE INSERT ON erasure_working_context_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=NEW.receipt_id)
    OR EXISTS(SELECT 1 FROM erasure_working_context_roots WHERE context_id=NEW.context_id)
    OR (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=NEW.receipt_id)
      +(SELECT count(*) FROM erasure_procedure_roots WHERE receipt_id=NEW.receipt_id)>=32
    OR NOT EXISTS(SELECT 1 FROM working_context_records WHERE context_id=NEW.context_id AND head_revision=NEW.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure context root requires an unsealed current identity'); END;

DROP TRIGGER erasure_source_root_binding;

CREATE TRIGGER erasure_source_root_binding BEFORE INSERT ON erasure_source_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=new.source_receipt_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id)+(SELECT count(*) FROM erasure_procedure_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON a.assertion_id=v.assertion_id
        WHERE a.assertion_id=new.assertion_id AND a.current_version=new.expected_version
        AND v.version=1 AND v.evidence_id=new.source_receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure source root requires an unsealed current identity'); END;

DROP TRIGGER erasure_atom_root_binding;

CREATE TRIGGER erasure_atom_root_binding BEFORE INSERT ON erasure_atom_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=new.atom_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id)+(SELECT count(*) FROM erasure_procedure_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM atoms WHERE id=new.atom_id AND revision=new.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure atom root requires an unsealed current identity'); END;

DROP TRIGGER erasure_receipt_seal;

CREATE TRIGGER erasure_receipt_seal BEFORE INSERT ON erasure_receipts
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id OR sequence=new.sequence OR (principal=new.principal AND command_id=new.command_id)) OR
    new.target_count!=(SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_working_context_roots WHERE receipt_id=new.receipt_id)+(SELECT count(*) FROM erasure_procedure_roots WHERE receipt_id=new.receipt_id) OR
    new.object_count!=(SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id) OR
    new.edge_count!=(SELECT count(*) FROM erasure_edges WHERE receipt_id=new.receipt_id) OR
    NOT EXISTS(SELECT 1 FROM erasure_gc WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='source'
        AND o.object_id=r.source_receipt_id AND o.object_revision=1)) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='atom'
        AND o.object_id=r.atom_id AND o.object_revision=r.expected_revision))
    OR EXISTS(SELECT 1 FROM erasure_working_context_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='working_context'
        AND o.object_id=r.context_id AND o.object_revision=r.expected_revision))
    OR EXISTS(SELECT 1 FROM erasure_procedure_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='procedure' AND o.object_id=r.candidate_id AND o.object_revision=r.expected_revision))
BEGIN SELECT RAISE(ABORT,'erasure receipt requires a complete bounded closure'); END;
