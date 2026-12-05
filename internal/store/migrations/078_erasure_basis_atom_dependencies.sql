-- Native audit capture reads typed scope_registry, including historical audits.
-- Current memberships already have memberships_scope_active; audit's UNIQUE
-- (atom_id,scope_id,revision) cannot bound a scope-first lookup.
CREATE INDEX erasure_basis_membership_events_scope
    ON membership_events(scope_id,atom_id,revision,event_id);
