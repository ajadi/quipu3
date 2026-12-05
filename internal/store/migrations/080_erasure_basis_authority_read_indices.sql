-- Exact scalar reverse paths; no changes to native audit/write semantics.
CREATE INDEX erasure_basis_legacy_canonical ON legacy_scope_bindings(scope_id,physical_scope);
CREATE INDEX erasure_basis_grants_scope ON client_grants(project_scope,grant_id);
