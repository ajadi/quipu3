package store

// CP's complete native cohort already covers both root tables, including
// historical and absent candidate addresses. Receipt capture separately reads
// their entire receipt-keyed union (LedgerReceipt/ReaderErasureReceiptRead).
// Append that missing inverse without nesting the inherited collector budget.
func erasureBasisProductionCPRootsCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionAtomEventCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if family == "erasure_working_context_roots" || family == "erasure_procedure_roots" {
			if rule.complete || len(rule.selectors) == 0 {
				return nil, errErasureBasisDependencyUncovered
			}
			for _, selector := range rule.selectors {
				if selector == nil {
					return nil, errErasureBasisDependencyUncovered
				}
			}
			rule.selectors = append(rule.selectors, func(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
				if p == nil || p.ctx != guards.ctx || p.exec != guards.exec {
					return errErasureBasisDependencyUncovered
				}
				if err := guards.live(); err != nil {
					return err
				}
				if err := policy.charge(0, 0); err != nil {
					return err
				}
				return erasureBasisCPRootReceiptDependents(p, id, emit)
			})
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

func erasureBasisCPRootReceiptDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if id.family != "erasure_working_context_roots" && id.family != "erasure_procedure_roots" {
		return errErasureBasisDependencyUncovered
	}
	// Fixed local scratch/frontier, independent of inherited collector depth.
	// The unique receipt_id lookup yields at most one scalar sequence identity.
	const localBytes = 4096
	if p.observer.maxRows < 1 || p.observer.maxBytes <= localBytes {
		return errErasureBasisMutationBudget
	}
	scope := p.dependencyScope()
	defer scope.close()
	if err := scope.charge(localBytes); err != nil {
		return err
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	if 512+len(id.family)+len(id.key) > localBytes {
		return errErasureBasisMutationBudget
	}
	var next erasureBasisPublicationIdentity
	found := false
	err = erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: "erasure_receipts", predicate: "receipt_id=?"}, []any{parts[0]}, func(candidate erasureBasisPublicationIdentity) error {
		if found || 1024+len(id.family)+len(id.key)+len(candidate.family)+len(candidate.key) > localBytes {
			return errErasureBasisMutationBudget
		}
		candidate.inserted = false
		next, found = candidate, true
		return nil
	})
	if err != nil {
		return err
	}
	if err = p.ctx.Err(); err != nil {
		return err
	}
	// Cursor closed, including its exact exhaustion probe, before emission.
	// Do not test root existence: an old/negative root address still changes
	// the receipt's count and authenticated target-union equation.
	if found {
		return emit(next)
	}
	return nil
}
