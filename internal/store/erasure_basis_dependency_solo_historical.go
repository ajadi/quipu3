package store

// Current native historical rows invalidate retained Solo source readers. Old
// deleted/changed tuples are supplied separately by the retained reverse catalog.
// This graph adds no complete-rule or writer activation claim.
func erasureBasisSoloHistoricalReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisSoloRemainingReadGraph()
	q := func(predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: "solo_payload_sources", index: "solo_payload_source_lookup", predicate: predicate, parts: parts}
	}
	for family, kind := range map[string]string{
		"assertion_versions": "assertion", "knowledge_versions": "knowledge",
		"working_context_versions": "working_context", "procedure_versions": "procedure",
	} {
		graph[family] = append(graph[family], q("target_ref_id=(SELECT target_ref_id FROM solo_targets INDEXED BY solo_target_uuid_identity WHERE target_kind<>'state' AND target_kind='"+kind+"' AND target_id=?) AND revision=?", 0, 1))
	}
	// The root event PK resolves the newly present atom/revision tuple.
	// The native UNIQUE(atom_id,atom_revision) constraint prohibits duplicates.
	for _, kind := range []string{"atom", "relation"} {
		graph["events"] = append(graph["events"], q("target_ref_id=(SELECT target_ref_id FROM solo_targets INDEXED BY solo_target_uuid_identity WHERE target_kind<>'state' AND target_kind='"+kind+"' AND target_id=(SELECT atom_id FROM events WHERE id=?)) AND revision=(SELECT atom_revision FROM events WHERE id=?)", 0, 0))
	}
	// Do not filter the changed row by outcome: accepted -> rejected changes
	// invalidate existing readers just as a newly accepted duplicate does.
	graph["state_effects"] = append(graph["state_effects"], q("target_ref_id=(SELECT target_ref_id FROM solo_targets INDEXED BY solo_target_state_identity WHERE target_kind='state' AND project_scope=(SELECT project_scope FROM state_effects WHERE sequence=?) AND state_kind=(SELECT kind FROM state_effects WHERE sequence=?) AND entity_id=(SELECT entity_id FROM state_effects WHERE sequence=?)) AND revision=(SELECT revision FROM state_effects WHERE sequence=?)", 0, 0, 0, 0))
	return graph
}
func erasureBasisSoloHistoricalReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisSoloHistoricalReadGraph()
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
