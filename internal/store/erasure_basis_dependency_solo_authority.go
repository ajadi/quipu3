package store

// Discovery requires the authenticated complete projection bootstrap first.
// Old DELETE/changed FK tuples remain the retained reverse catalog's job. No
// rule is marked globally complete and no writer is activated here.
func erasureBasisSoloAuthorityReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisSoloHistoricalReadGraph()
	q := func(index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: "solo_historical_authority", index: index, predicate: predicate, parts: parts}
	}
	graph["atoms"] = append(graph["atoms"], q("solo_historical_authority_revision", "atom_id=?", 0))
	graph["core_metadata"] = append(graph["core_metadata"], q("erasure_basis_solo_authority_core", "core_id=(SELECT core_id FROM core_metadata WHERE singleton=?)", 0))
	graph["events"] = append(graph["events"], q("", "image_kind='event' AND image_id=?", 0))
	graph["solo_payloads"] = append(graph["solo_payloads"], q("", "image_kind='payload' AND image_id=?", 0))
	for _, column := range []string{"before_payload_id", "after_payload_id"} {
		graph["solo_session_effects"] = append(graph["solo_session_effects"], q("", "image_kind='payload' AND image_id=(SELECT "+column+" FROM solo_session_effects WHERE session_id=? AND ordinal=?)", 0, 1))
	}
	// Target -> effects already uses solo_session_effect_target. Its reached
	// effect routes above cover both binding images without a target JSON scan.
	if _, ok := graph["solo_historical_authority"]; !ok {
		graph["solo_historical_authority"] = nil
	}
	return graph
}
func erasureBasisSoloAuthorityReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if err := requireSoloAuthorityObjectProjection(p.ctx, p.exec); err != nil {
		return err
	}
	graph := erasureBasisSoloAuthorityReadGraph()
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
		if current.family == "atoms" {
			query := erasureBasisInverseQuery{output: "solo_historical_authority", index: "erasure_basis_solo_authority_object_reverse", predicate: "object_id=?", parts: []int{0}}
			if err := erasureBasisDependencyBudgetRows(p, scope, query, []any{parts[0]}, "erasure_basis_solo_authority_objects", add); err != nil {
				return err
			}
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
