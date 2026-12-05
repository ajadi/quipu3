package store

// FinalRegistry is the current closed constructor head, not a certificate of
// full registry coverage. The remaining native consumers stay fail-closed.
func erasureBasisProductionFinalRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSourceInverseRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	// The only native assessment/basis readers are the two Source capture
	// branches through erasureBasisReadAssessment. SourceInverse exhausts and
	// authenticates both output cohorts before its first callback, including
	// absent/deleted input addresses. No other native adapter consumes them.
	for _, family := range []string{"evidence_assessments", "evidence_assessment_basis"} {
		rule, ok := out[family]
		if !ok || rule.complete || len(rule.selectors) != 1 || rule.selectors[0] == nil {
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
