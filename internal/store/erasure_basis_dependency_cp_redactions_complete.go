package store

// CPReadVersion reads both marker families by global copy identity; CPReadSeal
// binds each marker back to its actual native payload, receipt and object.
// The inherited CP complete cohort enumerates and captures all twelve CP
// families before emission, including absent/old input addresses. There is no
// additional receipt-wide marker reader: LedgerRedaction handles other kinds.
// Preserve those exact selectors and their budgets; certify only these two.
func erasureBasisProductionCPRedactionsCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionCPRootsCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	certified := 0
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if family == "erasure_working_context_redactions" || family == "erasure_procedure_redactions" {
			if rule.complete || len(rule.selectors) == 0 {
				return nil, errErasureBasisDependencyUncovered
			}
			for _, selector := range rule.selectors {
				if selector == nil {
					return nil, errErasureBasisDependencyUncovered
				}
			}
			rule.complete = true
			certified++
		}
		out[family] = rule
	}
	if certified != 2 {
		return nil, errErasureBasisDependencyUncovered
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
