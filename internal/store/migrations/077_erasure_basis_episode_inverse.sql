-- Exact inverse access paths for native Episode capture readers. No backfill
-- projection or independent authority: these index canonical native rows only.
CREATE INDEX erasure_basis_episode_entries_command ON episode_entries(principal,command_id,episode_id,sequence);
CREATE INDEX erasure_basis_episode_sources_evidence ON episode_sources(evidence_id,episode_id);
CREATE INDEX erasure_basis_episode_entry_sources_evidence ON episode_entry_sources(evidence_id,episode_id,sequence);
