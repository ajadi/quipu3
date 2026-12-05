-- Native capture inverses; no projection, observer table, or enrollment change.
CREATE INDEX erasure_basis_restore_authorization ON erasure_restore_audits(authorization_revision,ordinal);
CREATE INDEX erasure_basis_restore_head ON erasure_restore_audits(head_sequence,ordinal);
CREATE INDEX erasure_basis_restore_history_audit ON erasure_restore_history(audit_id,sequence);
CREATE INDEX erasure_basis_restore_closure_audit ON erasure_restore_closures(audit_id,history_sequence);
CREATE INDEX erasure_basis_restore_root_history ON erasure_restore_roots(history_sequence,target_kind,target_id);
