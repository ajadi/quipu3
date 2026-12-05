-- Exact immutable disclosure metadata for newly retained historical atom images.
-- Legacy rows deliberately receive no fabricated snapshot of today's authority.
CREATE TABLE solo_historical_authority (
    image_kind TEXT NOT NULL CHECK(image_kind IN ('event','payload')),
    image_id TEXT NOT NULL CHECK(length(image_id)=36),
    atom_id TEXT NOT NULL REFERENCES atoms(id),
    atom_revision INTEGER NOT NULL CHECK(atom_revision>0),
    core_id TEXT NOT NULL REFERENCES core_metadata(core_id),
    authority_version INTEGER NOT NULL CHECK(authority_version=1),
    authority_metadata TEXT NOT NULL CHECK(json_valid(authority_metadata) AND length(CAST(authority_metadata AS BLOB)) BETWEEN 1 AND 65536),
    authority_digest TEXT NOT NULL CHECK(length(authority_digest)=64 AND authority_digest NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(image_kind,image_id)
) STRICT;
CREATE INDEX solo_historical_authority_revision ON solo_historical_authority(atom_id,atom_revision,image_kind);
CREATE TRIGGER solo_historical_authority_insert BEFORE INSERT ON solo_historical_authority BEGIN
    SELECT CASE WHEN NEW.image_kind='event' AND NOT EXISTS(
        SELECT 1 FROM events e WHERE e.id=NEW.image_id AND e.atom_id=NEW.atom_id AND e.atom_revision=NEW.atom_revision)
        THEN RAISE(ABORT,'historical event authority binding mismatch') END;
    SELECT CASE WHEN NEW.image_kind='payload' AND NOT EXISTS(
        SELECT 1 FROM solo_payloads p JOIN solo_session_effects e ON p.payload_id IN (e.before_payload_id,e.after_payload_id)
        JOIN solo_targets t ON t.target_ref_id=e.target_ref_id
        WHERE p.payload_id=NEW.image_id AND p.core_id=NEW.core_id AND t.target_id=NEW.atom_id
        AND t.target_kind IN ('atom','relation') AND p.payload_state='present')
        THEN RAISE(ABORT,'historical payload authority binding mismatch') END;
END;
CREATE TRIGGER solo_historical_authority_update BEFORE UPDATE ON solo_historical_authority
BEGIN SELECT RAISE(ABORT,'historical authority is immutable'); END;
CREATE TRIGGER solo_historical_authority_delete BEFORE DELETE ON solo_historical_authority
BEGIN SELECT RAISE(ABORT,'historical authority is retained'); END;
