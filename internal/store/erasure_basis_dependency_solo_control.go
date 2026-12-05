package store

// This graph closes command/preview control reads, including predicates which
// had no positive relation before an INSERT. It is not a complete Solo registry:
// payload ownership, session phases, targets and historical readers remain separate.
func erasureBasisSoloControlReadGraph() map[string][]erasureBasisInverseQuery {
	q := func(output, index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: output, index: index, predicate: predicate, parts: parts}
	}
	return map[string][]erasureBasisInverseQuery{
		"solo_commands": {
			q("solo_command_initial_steps", "", "command_id=?", 0),
			q("solo_command_steps", "", "command_id=?", 0),
			q("solo_previews", "", "command_id=?", 0),
			// Apply commands consume a preview owned by a different command.
			// Reach that preview's seal/effects as well as an owned preview.
			q("solo_previews", "", "preview_id=(SELECT preview_id FROM solo_commands WHERE command_id=?)", 0),
			q("solo_compensation_receipts", "", "command_id=?", 0),
			q("solo_support_barriers", "", "command_id=?", 0),
		},
		"solo_command_initial_steps": {q("solo_commands", "", "command_id=?", 0)},
		"solo_command_steps": {
			// Later steps validate prior state, and compensation chooses the earliest
			// eligible step. Traverse even when the command's own image is unchanged.
			q("solo_commands", "", "command_id=?", 0),
		},
		"solo_compensation_receipts": {
			// Do not SELECT the receipt first: its absence is itself a step read.
			q("solo_commands", "", "command_id=?", 0),
		},
		"solo_support_barriers": {q("solo_commands", "", "command_id=?", 0)},
		"solo_previews": {
			q("solo_commands", "", "command_id=(SELECT command_id FROM solo_previews WHERE preview_id=?)", 0),
			q("solo_commands", "erasure_basis_commands_preview", "preview_id=?", 0),
			q("solo_preview_effects", "", "preview_id=?", 0),
			q("solo_preview_seals", "", "preview_id=?", 0),
		},
		"solo_preview_effects": {
			// Whole preview cohort for seal count/max, effect predecessor, and
			// commandStep's missing-compensation/support predicates.
			q("solo_previews", "", "preview_id=?", 0),
			q("solo_compensation_receipts", "erasure_basis_compensation_preview", "preview_id=? AND effect_ordinal=?", 0, 1),
		},
		"solo_preview_seals": {q("solo_previews", "", "preview_id=?", 0)},
		"solo_payload_sources": {
			// PK component 0 is available in old/new observed images even if this
			// source had no retained edge. All roles conservatively share the route.
			q("solo_preview_effects", "erasure_basis_preview_payload", "payload_id=?", 0),
		},
	}
}

// The caller composes this bounded current-native closure with the retained
// reverse catalog for old DELETE images; no inventory or whole-table scan occurs.
func erasureBasisSoloControlReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisSoloControlReadGraph()
	if _, ok := graph[id.family]; !ok {
		return errErasureBasisDependencyUncovered
	}
	queue := make([]erasureBasisPublicationIdentity, 0)
	seen := make(map[string]bool)
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, next.family, next.key); err != nil {
			return err
		}
		key := next.family + "\x00" + next.key
		if seen[key] {
			return nil
		}
		cost := 192 + len(key)
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		seen[key] = true
		queue = append(queue, next)
		return nil
	}
	if err := add(id); err != nil {
		return err
	}
	for n := 0; n < len(queue); n++ {
		current := queue[n]
		if n != 0 {
			if err := emit(current); err != nil {
				return err
			}
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, current.family, current.key)
		if err != nil {
			return err
		}
		for _, query := range graph[current.family] {
			args := make([]any, len(query.parts))
			for i, part := range query.parts {
				if part < 0 || part >= len(parts) {
					return errErasureBasisDependencyUncovered
				}
				args[i] = parts[part]
			}
			if err := erasureBasisAuthorityBudgetQuery(p, scope, query, args, add); err != nil {
				return err
			}
		}
	}
	return p.ctx.Err()
}
