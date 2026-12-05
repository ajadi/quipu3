package store

// Redaction completion combines the existing typed native-owner inverses with
// the receipt-wide/global first-seal cohort installed by Incoming. It certifies
// these eight inputs only; enumerating FTS consumers does not certify FTS.
func erasureBasisProductionRedactionCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionRedactionIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	certified := 0
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisRedactionIncomingInput(family) {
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
	if certified != 8 {
		return nil, errErasureBasisDependencyUncovered
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
