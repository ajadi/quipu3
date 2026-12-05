-- TASK-105: retained external envelopes are historical evidence, not rewritten
-- local seals. Absent identities have no live FK and remain permanently fenced.
CREATE TABLE erasure_restore_audits (
    ordinal INTEGER PRIMARY KEY CHECK(ordinal>0),
    audit_id TEXT NOT NULL UNIQUE CHECK(length(audit_id)=36),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64 AND snapshot_sha256 NOT GLOB '*[^0-9a-f]*'),
    snapshot_cutoff INTEGER NOT NULL CHECK(snapshot_cutoff>=0),
    head_sequence INTEGER NOT NULL CHECK(head_sequence>=0),
    head_hash TEXT NOT NULL CHECK(length(head_hash)=64 AND head_hash NOT GLOB '*[^0-9a-f]*'),
    disposition TEXT NOT NULL CHECK(disposition IN ('verified','unknown')),
    actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 256),
    authorization_revision INTEGER NOT NULL REFERENCES authorization_events(revision),
    restored_at INTEGER NOT NULL CHECK(restored_at>0)
) STRICT;
CREATE TABLE erasure_restore_history (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    receipt_id TEXT NOT NULL UNIQUE CHECK(length(receipt_id)=36),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    envelope TEXT NOT NULL CHECK(length(CAST(envelope AS BLOB)) BETWEEN 1 AND 16384 AND json_valid(envelope)),
    previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64 AND previous_hash NOT GLOB '*[^0-9a-f]*'),
    entry_hash TEXT NOT NULL CHECK(length(entry_hash)=64 AND entry_hash NOT GLOB '*[^0-9a-f]*'),
    audit_id TEXT NOT NULL REFERENCES erasure_restore_audits(audit_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE erasure_restore_roots (
    target_kind TEXT NOT NULL CHECK(target_kind IN ('atom','source_root')),
    target_id TEXT NOT NULL CHECK(length(target_id)=36),
    expected_revision INTEGER NOT NULL CHECK(expected_revision>0 AND (target_kind!='source_root' OR expected_revision<=1024)),
    history_sequence INTEGER NOT NULL REFERENCES erasure_restore_history(sequence),
    PRIMARY KEY(target_kind,target_id)
) STRICT;
CREATE TABLE erasure_restore_closures (
    history_sequence INTEGER PRIMARY KEY REFERENCES erasure_restore_history(sequence),
    receipt_id TEXT NOT NULL UNIQUE REFERENCES erasure_receipts(receipt_id),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    original_hash TEXT NOT NULL CHECK(length(original_hash)=64 AND original_hash NOT GLOB '*[^0-9a-f]*'),
    snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64 AND snapshot_sha256 NOT GLOB '*[^0-9a-f]*'),
    audit_id TEXT NOT NULL REFERENCES erasure_restore_audits(audit_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TRIGGER erasure_restore_history_insert BEFORE INSERT ON erasure_restore_history BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_restore_history WHERE sequence=NEW.sequence OR receipt_id=NEW.receipt_id)
        OR NEW.sequence!=(SELECT COALESCE(MAX(sequence),0)+1 FROM erasure_restore_history)
        OR NEW.previous_hash!=COALESCE((SELECT entry_hash FROM erasure_restore_history ORDER BY sequence DESC LIMIT 1),
            '0000000000000000000000000000000000000000000000000000000000000000')
        OR NEW.sequence IS NOT json_extract(NEW.envelope,'$.receipt.sequence')
        OR NEW.receipt_id IS NOT json_extract(NEW.envelope,'$.receipt.receipt_id')
        OR NEW.core_id IS NOT json_extract(NEW.envelope,'$.receipt.core_id')
        OR EXISTS(SELECT 1 FROM erasure_restore_audits WHERE audit_id=NEW.audit_id)
        THEN RAISE(ABORT,'restore history requires an unsealed exact next envelope') END;
END;
CREATE TRIGGER erasure_restore_history_update BEFORE UPDATE ON erasure_restore_history
BEGIN SELECT RAISE(ABORT,'restore history is immutable'); END;
CREATE TRIGGER erasure_restore_history_delete BEFORE DELETE ON erasure_restore_history
BEGIN SELECT RAISE(ABORT,'restore history is retained'); END;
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
CREATE TRIGGER erasure_restore_closure_insert BEFORE INSERT ON erasure_restore_closures BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_restore_closures WHERE history_sequence=NEW.history_sequence OR receipt_id=NEW.receipt_id)
        OR EXISTS(SELECT 1 FROM erasure_restore_audits WHERE audit_id=NEW.audit_id)
        OR NOT EXISTS(SELECT 1 FROM erasure_restore_history h JOIN erasure_receipts r ON r.sequence=h.sequence
            WHERE h.sequence=NEW.history_sequence AND h.entry_hash=NEW.original_hash
            AND r.receipt_id=NEW.receipt_id AND r.command_id=NEW.command_id AND r.core_id=h.core_id)
        THEN RAISE(ABORT,'restore closure requires exact local and original identities') END;
END;
CREATE TRIGGER erasure_restore_closure_update BEFORE UPDATE ON erasure_restore_closures
BEGIN SELECT RAISE(ABORT,'restore closure mapping is immutable'); END;
CREATE TRIGGER erasure_restore_closure_delete BEFORE DELETE ON erasure_restore_closures
BEGIN SELECT RAISE(ABORT,'restore closure mapping is retained'); END;
CREATE TRIGGER erasure_restore_audit_insert BEFORE INSERT ON erasure_restore_audits BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_restore_audits WHERE ordinal=NEW.ordinal OR audit_id=NEW.audit_id)
        OR NEW.ordinal!=(SELECT COALESCE(MAX(ordinal),0)+1 FROM erasure_restore_audits)
        OR NEW.authorization_revision!=(SELECT revision FROM authorization_config WHERE singleton=1)
        OR NEW.head_sequence!=(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history)
        OR NEW.head_hash!=COALESCE((SELECT entry_hash FROM erasure_restore_history ORDER BY sequence DESC LIMIT 1),
            '0000000000000000000000000000000000000000000000000000000000000000')
        OR (NEW.disposition='verified' AND NEW.snapshot_cutoff>NEW.head_sequence)
        OR EXISTS(SELECT 1 FROM erasure_restore_history h WHERE
            (SELECT count(*) FROM erasure_restore_roots r WHERE r.history_sequence=h.sequence)!=json_array_length(h.envelope,'$.receipt.targets'))
        OR EXISTS(SELECT 1 FROM erasure_restore_closures c WHERE c.audit_id=NEW.audit_id AND c.snapshot_sha256!=NEW.snapshot_sha256)
        OR EXISTS(SELECT 1 FROM authorization_config c,json_each(c.configuration,'$.bindings') b
            WHERE json_extract(b.value,'$.resolution') IS NOT 'ambiguous' OR COALESCE(json_extract(b.value,'$.user_scope'),'')!='')
        OR EXISTS(SELECT 1 FROM authorization_config c,json_each(c.configuration,'$.grants') g WHERE json_extract(g.value,'$.active') IS NOT 0)
        OR EXISTS(SELECT 1 FROM authorization_config c,json_each(c.configuration,'$.promotions') p WHERE json_extract(p.value,'$.active') IS NOT 0)
        THEN RAISE(ABORT,'restore audit requires reconciled history and denied restored rights') END;
END;
CREATE TRIGGER erasure_restore_audit_update BEFORE UPDATE ON erasure_restore_audits
BEGIN SELECT RAISE(ABORT,'restore audit is immutable'); END;
CREATE TRIGGER erasure_restore_audit_delete BEFORE DELETE ON erasure_restore_audits
BEGIN SELECT RAISE(ABORT,'restore audit is retained'); END;

-- A lost-history quarantine survives reopen and ordinary policy changes. A
-- staged recovery may publish a local seal only for its unsealed exact history.
CREATE TRIGGER erasure_restore_quarantine_config BEFORE UPDATE ON authorization_config
WHEN COALESCE((SELECT disposition='unknown' FROM erasure_restore_audits ORDER BY ordinal DESC LIMIT 1),0)
BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM json_each(NEW.configuration,'$.bindings') b
        WHERE json_extract(b.value,'$.resolution') IS NOT 'ambiguous' OR COALESCE(json_extract(b.value,'$.user_scope'),'')!='')
        OR EXISTS(SELECT 1 FROM json_each(NEW.configuration,'$.grants') g WHERE json_extract(g.value,'$.active') IS NOT 0)
        OR EXISTS(SELECT 1 FROM json_each(NEW.configuration,'$.promotions') p WHERE json_extract(p.value,'$.active') IS NOT 0)
        THEN RAISE(ABORT,'unknown restore history cannot activate rights') END;
END;
CREATE TRIGGER erasure_restore_quarantine_receipt BEFORE INSERT ON erasure_receipts
WHEN COALESCE((SELECT disposition='unknown' FROM erasure_restore_audits ORDER BY ordinal DESC LIMIT 1),0)
BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM erasure_restore_history h
        WHERE h.sequence=NEW.sequence AND NOT EXISTS(SELECT 1 FROM erasure_restore_audits a WHERE a.audit_id=h.audit_id))
        THEN RAISE(ABORT,'unknown restore history cannot append ordinary receipts') END;
END;

CREATE TRIGGER erasure_restore_atom_insert BEFORE INSERT ON atoms
WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='atom' AND target_id=NEW.id)
BEGIN SELECT RAISE(ABORT,'restored erased atom cannot be recreated'); END;
CREATE TRIGGER erasure_restore_assertion_insert BEFORE INSERT ON assertions
WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=NEW.assertion_id)
BEGIN SELECT RAISE(ABORT,'restored erased source cannot be recreated'); END;
CREATE TRIGGER erasure_restore_evidence_insert BEFORE INSERT ON evidence_records
WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=NEW.evidence_id)
BEGIN SELECT RAISE(ABORT,'restored erased evidence cannot be recreated'); END;
CREATE TRIGGER erasure_restore_intake_insert BEFORE INSERT ON intake_events
WHEN EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=NEW.receipt_id)
BEGIN SELECT RAISE(ABORT,'restored erased intake cannot be recreated'); END;
