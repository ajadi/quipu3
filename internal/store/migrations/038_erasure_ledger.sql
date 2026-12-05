-- TASK-105 S1: inert erasure metadata. No command admission or payload mutation
-- is available until authority, denial, GC and restore reconciliation are complete.
-- Insert the bounded closure/roots/GC row first and seal with the receipt last in
-- one transaction. Deferred receipt FKs prohibit committing an unsealed closure.
CREATE TABLE erasure_receipts (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT CHECK(sequence>0),
    receipt_id TEXT NOT NULL UNIQUE CHECK(length(receipt_id)=36),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    version INTEGER NOT NULL CHECK(version=1),
    policy_id TEXT NOT NULL CHECK(policy_id='explicit-erasure-v1'),
    policy_version INTEGER NOT NULL CHECK(policy_version=1),
    principal TEXT NOT NULL CHECK(length(principal) BETWEEN 1 AND 256),
    command_id TEXT NOT NULL CHECK(length(command_id)=36),
    command_fingerprint TEXT NOT NULL CHECK(length(command_fingerprint)=64 AND command_fingerprint NOT GLOB '*[^0-9a-f]*'),
    target_count INTEGER NOT NULL CHECK(target_count BETWEEN 1 AND 32),
    object_count INTEGER NOT NULL CHECK(object_count BETWEEN 1 AND 4096),
    edge_count INTEGER NOT NULL CHECK(edge_count BETWEEN 0 AND 16384),
    closure_fingerprint TEXT NOT NULL CHECK(length(closure_fingerprint)=64 AND closure_fingerprint NOT GLOB '*[^0-9a-f]*'),
    policy_epoch INTEGER NOT NULL CHECK(policy_epoch>0),
    recorded_at INTEGER NOT NULL CHECK(recorded_at>0),
    UNIQUE(principal,command_id)
) STRICT;

CREATE TABLE erasure_source_roots (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    source_receipt_id TEXT NOT NULL UNIQUE REFERENCES intake_events(receipt_id),
    assertion_id TEXT NOT NULL REFERENCES assertions(assertion_id),
    expected_version INTEGER NOT NULL CHECK(expected_version BETWEEN 1 AND 1024),
    PRIMARY KEY(receipt_id,source_receipt_id),
    FOREIGN KEY(assertion_id,expected_version) REFERENCES assertion_versions(assertion_id,version)
) STRICT;
CREATE TRIGGER erasure_source_root_binding BEFORE INSERT ON erasure_source_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=new.source_receipt_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM assertions a JOIN assertion_versions v ON a.assertion_id=v.assertion_id
        WHERE a.assertion_id=new.assertion_id AND a.current_version=new.expected_version
        AND v.version=1 AND v.evidence_id=new.source_receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure source root requires an unsealed current identity'); END;

CREATE TABLE erasure_atom_roots (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    atom_id TEXT NOT NULL UNIQUE REFERENCES atoms(id),
    expected_revision INTEGER NOT NULL CHECK(expected_revision>0),
    PRIMARY KEY(receipt_id,atom_id)
) STRICT;
CREATE TRIGGER erasure_atom_root_binding BEFORE INSERT ON erasure_atom_roots
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=new.atom_id) OR
    (SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id)>=32 OR
    NOT EXISTS(SELECT 1 FROM atoms WHERE id=new.atom_id AND revision=new.expected_revision)
BEGIN SELECT RAISE(ABORT,'erasure atom root requires an unsealed current identity'); END;

CREATE TABLE erasure_objects (
    receipt_id TEXT NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    object_kind TEXT NOT NULL CHECK(object_kind IN ('source','evidence','assertion','atom','atom_event',
        'knowledge','knowledge_command','episode','representation','representation_derivation',
        'state_effect','state_projection','state_checkpoint','state_view','maintenance_job',
        'memory_candidate','memory_effect','selection_event','history_capture','history_record',
        'contradiction_command','supersession_command','temporal_composition','cutover_receipt',
        'consolidation_plan','consolidation_selection')),
    object_id TEXT NOT NULL CHECK(length(object_id) BETWEEN 1 AND 256),
    object_revision INTEGER NOT NULL CHECK(object_revision>0),
    binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE INDEX erasure_object_identity ON erasure_objects(object_kind,object_id);
CREATE TRIGGER erasure_object_insert_only BEFORE INSERT ON erasure_objects
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=new.receipt_id AND object_kind=new.object_kind
        AND object_id=new.object_id AND object_revision=new.object_revision) OR
    (SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id)>=4096
BEGIN SELECT RAISE(ABORT,'erasure closure is sealed or exceeds its bound'); END;

CREATE TABLE erasure_edges (
    receipt_id TEXT NOT NULL,
    parent_kind TEXT NOT NULL, parent_id TEXT NOT NULL, parent_revision INTEGER NOT NULL,
    child_kind TEXT NOT NULL, child_id TEXT NOT NULL, child_revision INTEGER NOT NULL,
    PRIMARY KEY(receipt_id,parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision),
    FOREIGN KEY(receipt_id,parent_kind,parent_id,parent_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision),
    FOREIGN KEY(receipt_id,child_kind,child_id,child_revision)
        REFERENCES erasure_objects(receipt_id,object_kind,object_id,object_revision)
) STRICT;
CREATE TRIGGER erasure_edge_insert_only BEFORE INSERT ON erasure_edges
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_edges WHERE receipt_id=new.receipt_id AND parent_kind=new.parent_kind
        AND parent_id=new.parent_id AND parent_revision=new.parent_revision AND child_kind=new.child_kind
        AND child_id=new.child_id AND child_revision=new.child_revision) OR
    (SELECT count(*) FROM erasure_edges WHERE receipt_id=new.receipt_id)>=16384
BEGIN SELECT RAISE(ABORT,'erasure closure is sealed or exceeds its bound'); END;

CREATE TABLE erasure_gc (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES erasure_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    revision INTEGER NOT NULL CHECK(revision>0),
    phase TEXT NOT NULL CHECK(phase IN ('payloads','compact','backups','complete')),
    cursor_kind TEXT NOT NULL CHECK(length(cursor_kind)<=48),
    cursor_key TEXT NOT NULL CHECK(length(cursor_key)<=256),
    payload_rows_done INTEGER NOT NULL CHECK(payload_rows_done>=0),
    payload_bytes_removed INTEGER NOT NULL CHECK(payload_bytes_removed>=0),
    free_pages INTEGER CHECK(free_pages>=0),
    wal_bytes INTEGER CHECK(wal_bytes>=0),
    backup_expiry_at INTEGER CHECK(backup_expiry_at>0),
    pending_reason TEXT NOT NULL CHECK(pending_reason IN ('none','busy','budget','disk_full','io','backup_horizon_unknown')),
    updated_at INTEGER NOT NULL CHECK(updated_at>0),
    CHECK(phase!='complete' OR (pending_reason='none' AND free_pages IS NOT NULL AND free_pages=0 AND wal_bytes IS NOT NULL AND wal_bytes=0
        AND backup_expiry_at IS NOT NULL AND backup_expiry_at<=updated_at))
) STRICT;
CREATE TRIGGER erasure_gc_insert_only BEFORE INSERT ON erasure_gc
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_gc WHERE receipt_id=new.receipt_id) OR
    new.revision!=1 OR new.phase!='payloads' OR new.cursor_kind!='' OR new.cursor_key!='' OR
    new.payload_rows_done!=0 OR new.payload_bytes_removed!=0 OR new.free_pages IS NOT NULL OR
    new.wal_bytes IS NOT NULL OR new.backup_expiry_at IS NOT NULL OR new.pending_reason!='none'
BEGIN SELECT RAISE(ABORT,'erasure GC requires an unsealed initial state'); END;
CREATE TRIGGER erasure_gc_progress BEFORE UPDATE ON erasure_gc
WHEN new.receipt_id!=old.receipt_id OR new.revision!=old.revision+1 OR new.updated_at<old.updated_at OR
    new.payload_rows_done<old.payload_rows_done OR new.payload_bytes_removed<old.payload_bytes_removed OR
    CASE new.phase WHEN 'payloads' THEN 1 WHEN 'compact' THEN 2 WHEN 'backups' THEN 3 ELSE 4 END <
    CASE old.phase WHEN 'payloads' THEN 1 WHEN 'compact' THEN 2 WHEN 'backups' THEN 3 ELSE 4 END OR
    CASE new.phase WHEN 'payloads' THEN 1 WHEN 'compact' THEN 2 WHEN 'backups' THEN 3 ELSE 4 END >
    CASE old.phase WHEN 'payloads' THEN 1 WHEN 'compact' THEN 2 WHEN 'backups' THEN 3 ELSE 4 END+1 OR
    old.phase='complete' OR NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=old.receipt_id)
BEGIN SELECT RAISE(ABORT,'erasure GC progress requires a sealed monotone revision'); END;

CREATE TRIGGER erasure_receipt_seal BEFORE INSERT ON erasure_receipts
WHEN EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=new.receipt_id OR sequence=new.sequence OR (principal=new.principal AND command_id=new.command_id)) OR
    new.target_count!=(SELECT count(*) FROM erasure_source_roots WHERE receipt_id=new.receipt_id)+
        (SELECT count(*) FROM erasure_atom_roots WHERE receipt_id=new.receipt_id) OR
    new.object_count!=(SELECT count(*) FROM erasure_objects WHERE receipt_id=new.receipt_id) OR
    new.edge_count!=(SELECT count(*) FROM erasure_edges WHERE receipt_id=new.receipt_id) OR
    NOT EXISTS(SELECT 1 FROM erasure_gc WHERE receipt_id=new.receipt_id) OR
    EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='source'
        AND o.object_id=r.source_receipt_id AND o.object_revision=1)) OR
    EXISTS(SELECT 1 FROM erasure_atom_roots r WHERE r.receipt_id=new.receipt_id AND NOT EXISTS(
        SELECT 1 FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='atom'
        AND o.object_id=r.atom_id AND o.object_revision=r.expected_revision))
BEGIN SELECT RAISE(ABORT,'erasure receipt requires a complete bounded closure'); END;
CREATE TRIGGER erasure_receipt_immutable BEFORE UPDATE ON erasure_receipts
BEGIN SELECT RAISE(ABORT,'erasure receipts are immutable'); END;
CREATE TRIGGER erasure_receipt_required BEFORE DELETE ON erasure_receipts
BEGIN SELECT RAISE(ABORT,'erasure receipts are retained'); END;
CREATE TRIGGER erasure_source_root_immutable BEFORE UPDATE ON erasure_source_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are immutable'); END;
CREATE TRIGGER erasure_source_root_required BEFORE DELETE ON erasure_source_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are retained'); END;
CREATE TRIGGER erasure_atom_root_immutable BEFORE UPDATE ON erasure_atom_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are immutable'); END;
CREATE TRIGGER erasure_atom_root_required BEFORE DELETE ON erasure_atom_roots
BEGIN SELECT RAISE(ABORT,'erasure roots are retained'); END;
CREATE TRIGGER erasure_object_immutable BEFORE UPDATE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is immutable'); END;
CREATE TRIGGER erasure_object_required BEFORE DELETE ON erasure_objects
BEGIN SELECT RAISE(ABORT,'erasure closure is retained'); END;
CREATE TRIGGER erasure_edge_immutable BEFORE UPDATE ON erasure_edges
BEGIN SELECT RAISE(ABORT,'erasure closure is immutable'); END;
CREATE TRIGGER erasure_edge_required BEFORE DELETE ON erasure_edges
BEGIN SELECT RAISE(ABORT,'erasure closure is retained'); END;
CREATE TRIGGER erasure_gc_required BEFORE DELETE ON erasure_gc
BEGIN SELECT RAISE(ABORT,'erasure GC state is retained'); END;
