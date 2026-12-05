package store

// UsageMaintenanceInverse retains the whole native Usage/marker cohort for
// Usage2 inputs, including absent and previous addresses. CPInputs and
// CPComplete retain Procedure's exact usage_outcome existence reader, including
// historical Procedure versions. Ledger closure reads retained object metadata;
// its live Usage first-redaction binding is validated by UsageRead in whole4.
// This certifies dependency routing only, never native-writer enrollment.
func erasureBasisProductionUsageCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSourceReceiptsCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "usage_outcomes", "usage_outcome_dependencies":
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
