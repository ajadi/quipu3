package store

// This graph covers nested capture helper reads as well as direct grant reads.
// Its intermediate nodes do NOT certify those families' other native readers.
// Registry activation must independently provide complete rules for every
// reached family; affectedDependencyIdentities refuses any pending rule.
func erasureBasisGrantReadGraph() map[string][]erasureBasisInverseQuery {
	q := func(output, index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: output, index: index, predicate: predicate, parts: parts}
	}
	return map[string][]erasureBasisInverseQuery{
		"authorization_events": {
			q("client_grants", "erasure_basis_grants_policy", "policy_revision=?", 0),
		},
		"client_grants": {
			q("client_grant_events", "", "grant_id=?", 0),
			q("client_attribution", "erasure_basis_attribution_grant", "grant_id=?", 0),
			q("solo_commands", "erasure_basis_commands_grant", "grant_id=?", 0),
			q("solo_session_admissions", "erasure_basis_admissions_grant", "grant_id=?", 0),
		},
		"client_grant_events": {q("client_grants", "", "grant_id=?", 0)},
		"client_attribution": {
			// UNIQUE(origin_kind,origin_id), including absent-to-present readers.
			q("solo_session_admissions", "", "origin_kind='intake' AND origin_id=?", 0),
		},
		"solo_commands": {
			q("solo_command_initial_steps", "", "command_id=?", 0),
			q("solo_command_steps", "", "command_id=?", 0),
			q("solo_previews", "", "command_id=?", 0),
			q("solo_compensation_receipts", "", "command_id=?", 0),
			q("solo_support_barriers", "", "command_id=?", 0),
			q("solo_integrity_jobs", "", "command_id=?", 0),
			q("solo_integrity_steps", "", "command_id=?", 0),
			q("solo_restore_dispositions", "", "disposition_command_id=?", 0),
			q("solo_restore_dispositions", "erasure_basis_restore_command", "restore_command_id=?", 0),
		},
		"solo_integrity_jobs": {q("solo_integrity_steps", "", "job_id=?", 0)},
		"solo_previews": {
			q("solo_preview_effects", "", "preview_id=?", 0),
			q("solo_preview_seals", "", "preview_id=?", 0),
		},
		"solo_preview_effects": {
			q("solo_compensation_receipts", "erasure_basis_compensation_preview", "preview_id=? AND effect_ordinal=?", 0, 1),
		},
		"solo_session_admissions": {
			q("solo_session_admission_seals", "", "admission_id=?", 0),
			q("solo_session_consumers", "", "admission_id=?", 0),
			q("solo_session_consumer_receipts", "", "admission_id=?", 0),
			q("solo_session_effects", "erasure_basis_effects_admission", "admission_id=?", 0),
			// Keep the output on its real native PK table; do not hide orphan
			// projection rows or invent a source/output codec exception.
			q("solo_payloads", "", "payload_id=(SELECT origin_payload_id FROM solo_session_admissions WHERE admission_id=?)", 0),
		},
		"solo_session_effects": {
			q("solo_effect_sources", "", "session_id=? AND ordinal=?", 0, 1),
			q("solo_effect_seals", "", "session_id=? AND ordinal=?", 0, 1),
			q("solo_preview_effects", "erasure_basis_preview_effect", "session_id=? AND session_effect_ordinal=?", 0, 1),
		},
	}
}

// erasureBasisGrantReadDependents runs within the publication's transaction.
// The graph must expand even when an intermediate capture image is unchanged:
// nested helper validation can change without changing the emitted metadata.
// No nested SQL executes while a native inverse cursor is open.
func erasureBasisGrantReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisGrantReadGraph()
	// Registry attachment uses these exact input nodes. A changed intermediate
	// must reach the same nested native readers as a grant-root traversal.
	// Output-only leaves and unknown families remain unsupported entry points.
	if _, declared := graph[id.family]; !declared {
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
		// Charge fixed queue/map/vector overhead as well as retained PK bytes.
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
