package store

// Closed composition preserves every predecessor rule. This is a read-rule
// constructor, never an enrollment or all-writer certificate.
func erasureBasisProductionSelectionIncomingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionEmbeddingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisSelectionIncomingInput(family) {
			inherited := append([]erasureBasisDependencySelector(nil), rule.selectors...)
			rule.selectors = []erasureBasisDependencySelector{func(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
				if p == nil || p.ctx != guards.ctx || p.exec != guards.exec {
					return errErasureBasisDependencyUncovered
				}
				if err := guards.live(); err != nil {
					return err
				}
				if err := policy.charge(0, 0); err != nil {
					return err
				}
				return erasureBasisSelectionIncomingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

// Inputs are the actual SelectionLoad/Seal/EventMetadata/EventRoots reads.
// This adds incoming routes only; existing completeness flags remain unchanged.
func erasureBasisSelectionIncomingInput(family string) bool {
	switch family {
	case "knowledge_selections", "selection_events", "selection_event_roots",
		"knowledge_records", "knowledge_versions", "knowledge_sources", "knowledge_source_identities",
		"assertion_versions", "evidence_records", "intake_events",
		"erasure_retained_redactions", "erasure_receipts", "erasure_objects", "erasure_retained_copies":
		return true
	}
	return false
}

// Conservative inverse: inspect the bounded scalar-PK Selection cohort, not a
// lifetime JSON filter. It also covers missing-to-present native addresses and
// old refs no longer present in a final image. All native semantic validation
// remains in capture; no payload is hydrated by discovery.
func erasureBasisSelectionIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if !erasureBasisSelectionIncomingInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	var queue []erasureBasisPublicationIdentity
	seen := make(map[string]bool)
	scope := p.dependencyScope()
	defer scope.close()
	add := func(id erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key); err != nil {
			return err
		}
		if _, ok := erasureBasisCaptureAdapter(id.family); !ok {
			return errErasureBasisCaptureUnsupported
		}
		key := id.family + "\x00" + id.key
		if seen[key] {
			return nil
		}
		cost := 224 + len(key)
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		id.inserted = false
		seen[key] = true
		queue = append(queue, id)
		return nil
	}
	if err := add(root); err != nil {
		return err
	}
	for _, selector := range inherited {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		err := scope.inherit(selector, root, add)
		if err != nil {
			return err
		}
	}
	// All three native Selection consumers, including recursive root absence
	// probes. Discovery reads only typed scalar PKs; capture validates semantics.
	families := []string{"knowledge_selections", "selection_events", "selection_event_roots"}
	for _, family := range families {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		remainingRows := p.observer.maxRows - len(queue)
		if remainingRows == 0 {
			var present bool
			// family is from the private compiled list above, never caller SQL.
			if err := p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM "`+family+`" LIMIT 1)`).Scan(&present); err != nil {
				return err
			}
			if present {
				return errErasureBasisMutationBudget
			}
			continue
		}
		// Reserve cursor/scan/key scratch before opening it. Callbacks charge the
		// retained, deduplicated frontier against the remaining budget while the
		// reservation remains live. Release only after the cursor is closed.
		scratch := scope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(scratch); err != nil {
			return err
		}
		copyPublication := *p
		copyObserver := *p.observer
		copyPublication.observer = &copyObserver
		copyObserver.maxRows, copyObserver.maxBytes = remainingRows, int(scratch)
		err := copyPublication.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: family, predicate: "1"}, nil, add)
		scope.release(scratch)
		if err != nil {
			return err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	// Includes inherited results: no externally visible partial cohort when a
	// later cursor, budget, cancellation or native key validation fails.
	for _, id := range queue[1:] {
		if err := emit(id); err != nil {
			return err
		}
	}
	return nil
}
