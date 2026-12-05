package store

import "context"

// This closes the two internal source families only. Headers, entries and
// commands also feed Context/Procedure and redaction readers outside this
// composition; their existing completeness status is preserved.
func erasureBasisComposeEpisodeRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+7)
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"episode_sources", "episode_entry_sources"} {
		if prior := out[family]; prior.complete || len(prior.selectors) != 0 {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisEpisodeDependents}}
	}
	for _, family := range []string{"episodes", "episode_entries", "episode_commands", "episode_heads", "evidence_records"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisEpisodeDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishEpisodeChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeEpisodeRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisEpisodeDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || emit == nil {
		return errErasureBasisPublication
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	query := func(output, index, predicate string, args ...any) error {
		return p.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: output, index: index, predicate: predicate}, args, emit)
	}
	switch id.family {
	case "episodes", "episode_heads", "episode_entries", "episode_sources", "episode_entry_sources":
		// The head validates whole entry/source counts and final revision/time.
		// Source first_sequence validates the minimum member sequence; header and
		// entry normalization consumes complete reference sets. Expand the whole
		// episode, never just the neighbor present in the previous catalog. PKs
		// lead with episode_id; commands have UNIQUE(episode_id,sequence).
		for _, family := range []string{"episodes", "episode_heads", "episode_entries", "episode_sources", "episode_entry_sources", "episode_commands"} {
			index := ""
			if family == "episode_commands" {
				index = "sqlite_autoindex_episode_commands_2"
			}
			if err := query(family, index, "episode_id=?", parts[0]); err != nil {
				return err
			}
		}
	case "episode_commands":
		// Discover consumers even if this command address has no row. Reading
		// the command row to obtain episode_id would lose missing->present edges.
		if err := query("episodes", "sqlite_autoindex_episodes_2", "creator=? AND command_id=?", parts[0], parts[1]); err != nil {
			return err
		}
		if err := query("episode_entries", "erasure_basis_episode_entries_command", "principal=? AND command_id=?", parts[0], parts[1]); err != nil {
			return err
		}
	case "evidence_records":
		// Both adapters read native Evidence; StructuredEpisode also validates
		// the complete normalized source cohort. Emitted members expand that
		// cohort after the cursor closes. Do not certify Evidence's other readers.
		for _, family := range []string{"episode_sources", "episode_entry_sources"} {
			index := "erasure_basis_episode_sources_evidence"
			if family == "episode_entry_sources" {
				index = "erasure_basis_episode_entry_sources_evidence"
			}
			if err := query(family, index, "evidence_id=?", parts[0]); err != nil {
				return err
			}
		}
	default:
		return errErasureBasisDependencyUncovered
	}
	return p.ctx.Err()
}
