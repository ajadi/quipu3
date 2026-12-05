-- Bounded global singleton-core inverse discovery. No new authority or writer.
CREATE INDEX erasure_basis_solo_commands_core ON solo_commands(core_id,command_id);
CREATE INDEX erasure_basis_solo_sessions_core ON solo_sessions(core_id,session_id);
CREATE INDEX erasure_basis_receipts_core ON erasure_receipts(core_id,sequence);
