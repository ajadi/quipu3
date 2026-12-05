package store

// Closed composition preserves every predecessor rule. This is a read-rule
// constructor, never an enrollment or all-writer certificate.
func erasureBasisProductionRepresentationRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSelectionIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisRepresentationIncomingInput(family) {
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
				return erasureBasisRepresentationIncomingCollect(p, id, inherited, emit)
			}}
		}
		if family == "representations" || family == "representation_derivations" {
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

// Inputs are the complete StructuredRepresentation -> StructuredKnowledge ->
// native source proof and both copy first-seal/GC equations. Negative probes
// require the same route even when their referenced final native row is absent.
func erasureBasisRepresentationIncomingInput(family string) bool {
	switch family {
	case "representations", "representation_derivations",
		"knowledge_records", "knowledge_versions", "knowledge_commands",
		"knowledge_sources", "knowledge_source_identities", "knowledge_parent_edges", "knowledge_parent_bindings",
		"assertions", "assertion_versions", "evidence_records", "intake_events",
		"erasure_payload_redactions", "source_lifecycle_receipts", "source_retention_receipts",
		"state_authority", "state_effects", "intake_outbox",
		"erasure_copy_redactions", "erasure_receipts", "erasure_objects", "erasure_gc":
		return true
	}
	return false
}

// Conservative inverse: inspect the bounded scalar-PK representation/copy-redaction cohort, not a
// lifetime JSON filter. It also covers missing-to-present native addresses and
// old refs no longer present in a final image. All native semantic validation
// remains in capture; no payload is hydrated by discovery.
func erasureBasisRepresentationIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if !erasureBasisRepresentationIncomingInput(root.family) {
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
	// Both native pair members and their external copy-redaction reader. The
	// latter validates target existence through erasure_structured_copies (VIEW).
	// Discovery reads typed scalar PKs; capture remains authoritative.
	families := []string{"representations", "representation_derivations", "erasure_copy_redactions"}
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
