package store

// SelectionIncoming enumerates the bounded native Selection3 cohort before any
// external emission. Its PK routes include absent, old and first-seal roots;
// native capture authenticates each discovered image. This constructor certifies
// dependency routing only, never writer enrollment.
func erasureBasisProductionSelectionCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSourceCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "knowledge_selections", "selection_events", "selection_event_roots":
			if rule.complete || len(rule.selectors) != 1 || rule.selectors[0] == nil {
				return nil, errErasureBasisDependencyUncovered
			}
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
