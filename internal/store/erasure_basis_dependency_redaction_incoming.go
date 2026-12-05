package store

// The native first-seal readers are global by copy address, not by the
// receipt which happens to initiate the current mutation. Ledger redaction
// capture additionally verifies the entire original receipt's native copies.
// Keep the existing typed owner inverses and discover the complete seal cohort.
var erasureBasisRedactionIncomingFamilies = []string{
	"erasure_atom_redactions", "erasure_copy_redactions", "erasure_history_redactions",
	"erasure_operational_redactions", "erasure_retained_redactions",
	"erasure_usage_outcome_redactions", "erasure_vector_scrubs", "maintenance_jobs",
}

func erasureBasisRedactionIncomingInput(family string) bool {
	for _, own := range erasureBasisRedactionIncomingFamilies {
		if own == family {
			return true
		}
	}
	return false
}

// Incoming only: this constructor deliberately preserves predecessor complete
// bits. The independent consumer inventory and genuine first-seal regressions
// must establish the completion certificate separately.
func erasureBasisProductionRedactionIncomingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionCPRedactionsCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisRedactionIncomingInput(family) {
			inherited := rule.selectors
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
				return erasureBasisRedactionIncomingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

func erasureBasisRedactionIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisRedactionIncomingInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	scope := p.dependencyScope()
	defer scope.close()
	// Charge the root before allocating the retained map entry. Its negative
	// address is deliberately valid even when no marker row exists yet.
	if err := scope.charge(int64(256 + len(root.family) + len(root.key))); err != nil {
		return err
	}
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	var frontier []erasureBasisPublicationIdentity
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
		if len(seen) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(256 + len(key))); err != nil {
			return err
		}
		seen[key] = true
		next.inserted = false
		frontier = append(frontier, next)
		return nil
	}
	for _, selector := range inherited {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		if err := scope.inherit(selector, root, add); err != nil {
			return err
		}
	}
	for _, family := range []string{
		"erasure_atom_redactions", "erasure_copy_redactions", "erasure_history_redactions",
		"erasure_operational_redactions", "erasure_retained_redactions", "erasure_usage_outcome_redactions",
		"erasure_vector_scrubs", "erasure_fts_scrubs", "maintenance_jobs", "state_projection", "state_retention_views",
	} {
		// Native PK enumeration authenticates no payload. The publication's
		// ordinary native capture subsequently authenticates every emitted fact.
		// FTS is a real atom-marker consumer, but is not certified here.
		if err := erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: family, predicate: "1"}, nil, add); err != nil {
			return err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	// No outward prefix survives late native query/key/budget refusal. Parent
	// frontier charges stay live while the downstream callback is executing.
	for _, id := range frontier {
		if err := emit(id); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
