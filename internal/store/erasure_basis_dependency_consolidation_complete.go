package store

// ConsolidationIncoming closes all five native consolidation readers and the
// receipt-wide retained ledger consumer. CutoverComplete supplies the inherited
// retained-copy and Cutover routes for the two physical payload families.
// No writer enrollment, publication authority, query or budget changes here.
func erasureBasisProductionConsolidationCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionConsolidationIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "consolidation_plans", "consolidation_selections", "consolidation_group_heads", "consolidation_reference_sets", "consolidation_references":
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
