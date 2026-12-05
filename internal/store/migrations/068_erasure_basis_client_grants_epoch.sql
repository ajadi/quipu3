-- Inverse of Authority capture's policy_state.epoch >= grant.policy_epoch.
-- No row, trigger, foreign key or historical descriptor bytes are rewritten.
CREATE INDEX erasure_basis_client_grants_epoch ON client_grants(policy_epoch,grant_id);
