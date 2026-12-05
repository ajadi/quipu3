-- Native inverse access paths for current grant identity and issuance policy.
-- Indexes change neither row images nor existing FK/trigger contracts.
CREATE INDEX erasure_basis_grants_policy ON client_grants(policy_revision,grant_id);
CREATE INDEX erasure_basis_attribution_grant ON client_attribution(grant_id,receipt_id);
CREATE INDEX erasure_basis_commands_grant ON solo_commands(grant_id,command_id);
CREATE INDEX erasure_basis_admissions_grant ON solo_session_admissions(grant_id,admission_id);

-- Coordinator-approved transitive reader paths. These seeks cover
-- helper calls inside captures, not just native FK references.
CREATE INDEX erasure_basis_effects_admission ON solo_session_effects(admission_id,session_id,ordinal);
CREATE INDEX erasure_basis_preview_effect ON solo_preview_effects(session_id,session_effect_ordinal,preview_id,ordinal);
CREATE INDEX erasure_basis_compensation_preview ON solo_compensation_receipts(preview_id,effect_ordinal,command_id);
CREATE INDEX erasure_basis_restore_command ON solo_restore_dispositions(restore_command_id,disposition_command_id);
