package store

// These are input-family completeness claims, not enrollment or proof that
// their external dependencies are complete. Atom/Event/Core/ScopeRegistry stay
// pending: their remaining native consumers require separate inverse work.
var erasureBasisAtomAuthorityCompleteFamilies = []string{
	"object_guards", "authorization_events", "client_grant_events", "client_grants",
	"legacy_scope_bindings", "project_registry", "scopes", "schema_migrations",
}

// Construct the required aggregate here: an arbitrary registry cannot supply
// unverifiable completeness prerequisites. All existing rules are preserved.
func erasureBasisProductionAtomAuthorityRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionLedgerResidualRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	if _, err := erasureBasisDependencyResidual(base); err != nil {
		return nil, err
	}
	if err := guards.live(); err != nil {
		return nil, err
	}
	if policy == nil || policy.ctx != guards.ctx || policy.exec != guards.exec {
		return nil, errErasureBasisDependencyUncovered
	}
	if err := policy.charge(0, 0); err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range erasureBasisAtomAuthorityCompleteFamilies {
		rule := out[family]
		if rule.complete {
			return nil, errErasureBasisDependencyUncovered
		}
		selectors := append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "object_guards", "scopes":
			selectors = append(selectors, guards.atomDependents)
		}
		switch family {
		case "authorization_events":
			selectors = append(selectors, erasureBasisAuthorityLedgerDependents)
		case "client_grants", "client_grant_events", "legacy_scope_bindings", "scopes":
			selectors = append(selectors, erasureBasisAuthorityReadDependents)
		}
		// Wrap inherited selectors as well: some older graphs stream their BFS.
		// A late failure must not leak an apparently validated partial cohort.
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
			return erasureBasisAtomAuthorityBuffer(p, id, selectors, emit)
		}}
		rule.complete = true
		out[family] = rule
	}
	return out, nil
}

// Writer-side logical frontier budget, distinct from verifier step budgets.
// Capture/hydration remains in the actual publication after all selectors pass.
func erasureBasisAtomAuthorityBuffer(p *erasureBasisPublication, root erasureBasisPublicationIdentity, selectors []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	seen := map[string]bool{}
	queue := []erasureBasisPublicationIdentity{}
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
		cost := int64(192 + len(key))
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(cost); err != nil {
			return err
		}
		seen[key] = true
		id.inserted = false
		queue = append(queue, id)
		return nil
	}
	if err := add(root); err != nil {
		return err
	}
	for _, selector := range selectors {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		if err := scope.inherit(selector, root, add); err != nil {
			return err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	for _, id := range queue[1:] {
		if err := emit(id); err != nil {
			return err
		}
	}
	return nil
}
