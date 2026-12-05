package store

// Closed composition preserves every predecessor rule. This is a read-rule
// constructor, never an enrollment or all-writer certificate.
func erasureBasisProductionEmbeddingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionMemoryRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisEmbeddingInput(family) {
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
				return erasureBasisEmbeddingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	for _, family := range erasureBasisEmbeddingFamilies() {
		rule, ok := out[family]
		if !ok || rule.complete || len(rule.selectors) != 1 {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.complete = true
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

func erasureBasisEmbeddingFamilies() []string {
	return []string{"embedding_generations", "embedding_reindex_items"}
}

// Actual RemainingSmall existence reads, plus generation consumers in native
// redaction equations. No current Cutover leaf is read by its retained manifest.
func erasureBasisEmbeddingInput(family string) bool {
	switch family {
	case "embedding_generations", "embedding_reindex_items", "atoms":
		return true
	}
	return false
}

// Conservative inverse: inspect the bounded scalar-PK embedding/marker cohort, not a
// lifetime JSON filter. It also covers missing-to-present native addresses and
// old refs no longer present in a final image. All native semantic validation
// remains in capture; no payload is hydrated by discovery.
func erasureBasisEmbeddingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if !erasureBasisEmbeddingInput(root.family) {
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
	// Redaction reads generation dimensions/status-independent identity; the
	// ledger scrub retains a typed generation relation. Both marker tables are
	// conservative outputs because native marker kind is decoded only in capture.
	families := []string{"embedding_generations", "embedding_reindex_items", "erasure_atom_redactions", "erasure_copy_redactions", "erasure_vector_scrubs"}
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
