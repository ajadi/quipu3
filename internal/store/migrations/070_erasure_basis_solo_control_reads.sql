-- Bounded reverse reads for commandStep's preview and missing-support predicates.
-- Additive access paths only: no new authority, projection or registry enrollment.
CREATE INDEX erasure_basis_commands_preview ON solo_commands(preview_id,command_id);
CREATE INDEX erasure_basis_preview_payload ON solo_preview_effects(payload_id,preview_id,ordinal);
