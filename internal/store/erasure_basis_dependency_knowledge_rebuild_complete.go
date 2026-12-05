package store

// Closed composition: preserve every installed inverse and certify only the
// three rebuild inputs whose complete native consumers are enumerated below.
func erasureBasisProductionKnowledgeRebuildRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionAtomAuthorityRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "knowledge_rebuild_plans", "knowledge_rebuild_reference_sets", "knowledge_rebuild_references":
			rule.selectors = append(rule.selectors, erasureBasisKnowledgeRebuildDependents)
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err = erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

// All three native captures authenticate the entire (principal,command)
// cohort, even when the selected child is absent. Ledger retained-redaction
// capture also reads the plan through its typed copy address. A negative marker
// probe is essential: the original plan has no positive redaction relation.
func erasureBasisKnowledgeRebuildDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	switch id.family {
	case "knowledge_rebuild_reference_sets", "knowledge_rebuild_references":
		// 044 forbids UPDATE/DELETE; refuse proof lost by a disabled native guard.
		for _, mutation := range p.observer.rows {
			if mutation.Family == id.family && mutation.OldKey != "" {
				return errErasureBasisDependencyUncovered
			}
		}
	case "knowledge_rebuild_plans":
		// 032/051 keep routing principal/command and target/job identities immutable.
		// Allowed proposal and authenticated GC updates retain this exact cohort.
	default:
		return errErasureBasisDependencyUncovered
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	principal, command := parts[0].(string), parts[1].(string)
	queue := []erasureBasisPublicationIdentity{}
	seen := map[erasureBasisPublicationIdentity]bool{}
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if seen[next] {
			return nil
		}
		cost := 192 + len(next.family) + 1 + len(next.key)
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		seen[next] = true
		queue = append(queue, next)
		return nil
	}
	// Each native cursor's raw/scalar/key buffers coexist with queue. Hold
	// a private remaining-byte reservation until its close, including add.
	query := func(q erasureBasisInverseQuery, args []any) error {
		scratch := scope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(scratch); err != nil {
			return err
		}
		cursorPublication, cursorObserver := *p, *p.observer
		cursorPublication.observer = &cursorObserver
		cursorObserver.maxBytes = int(scratch)
		err := cursorPublication.dependencyNativeInverseQuery(q, args, add)
		scope.release(scratch)
		return err
	}
	for _, family := range []string{"knowledge_rebuild_plans", "knowledge_rebuild_reference_sets", "knowledge_rebuild_references"} {
		if err = query(erasureBasisInverseQuery{output: family, predicate: "principal=? AND command_id=?"}, []any{principal, command}); err != nil {
			return err
		}
	}
	if err = query(erasureBasisInverseQuery{output: "erasure_retained_redactions", predicate: "copy_kind=? AND copy_id=? AND copy_revision=?"}, []any{"knowledge_rebuild_plan", erasureRebuildID(principal, command), int64(1)}); err != nil {
		return err
	}
	// No native cursor or partially admitted frontier escapes before all queries
	// and aggregate bounds finish. Each query forces a leading primary-key range.
	if err = p.ctx.Err(); err != nil {
		return err
	}
	for _, next := range queue {
		if err = emit(next); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
