-- StateImage reads the latest accepted effect for each retained entity. Seek
-- retained images by that same entity before applying the horizon predicate.
CREATE INDEX erasure_basis_state_views_entity
ON state_retention_views(project_scope,kind,entity_id,horizon_sequence);
