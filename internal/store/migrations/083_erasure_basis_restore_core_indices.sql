-- Native core identity reads in restore audit/history capture (TASK-143).
CREATE INDEX erasure_basis_restore_audit_core ON erasure_restore_audits(core_id,ordinal);
CREATE INDEX erasure_basis_restore_history_core ON erasure_restore_history(core_id,sequence);
