-- Physical reverse projection of authenticated, immutable authority Objects.
-- Legacy rows are populated only by the bounded canonical-body backfill.
CREATE TABLE erasure_basis_solo_authority_objects (
 image_kind TEXT NOT NULL CHECK(image_kind IN ('event','payload')),
 image_id TEXT NOT NULL CHECK(length(image_id)=36),
 ordinal INTEGER NOT NULL CHECK(ordinal>=0 AND ordinal<256),
 object_id TEXT NOT NULL CHECK(length(object_id)=36),
 object_revision INTEGER NOT NULL CHECK(object_revision>=1),
 authority_digest TEXT NOT NULL CHECK(length(authority_digest)=64 AND authority_digest NOT GLOB '*[^0-9a-f]*'),
 PRIMARY KEY(image_kind,image_id,ordinal),
 UNIQUE(image_kind,image_id,object_id),
 FOREIGN KEY(image_kind,image_id) REFERENCES solo_historical_authority(image_kind,image_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX erasure_basis_solo_authority_object_reverse
 ON erasure_basis_solo_authority_objects(object_id,image_kind,image_id);
CREATE INDEX erasure_basis_solo_authority_core
 ON solo_historical_authority(core_id,image_kind,image_id);

-- Readiness is physical metadata, not an enrollment certificate. Only the
-- terminal authenticated bootstrap may raise this fence.
CREATE TABLE erasure_basis_solo_authority_projection_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 complete INTEGER NOT NULL CHECK(complete IN (0,1))
) STRICT;
INSERT INTO erasure_basis_solo_authority_projection_state VALUES(1,0);
