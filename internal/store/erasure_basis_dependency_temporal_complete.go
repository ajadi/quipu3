package store

// TemporalComplete is a partial registry head. Composition3 and unrelated
// families remain fail-closed. The inherited bounded collectors are unchanged.
func erasureBasisProductionTemporalCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionFinalRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	// TemporalInverse authenticates the complete Temporal7 native-reader cohort.
	// The only external Temporal4 reader is RemainingMaintenance's exact frame
	// existence probe. The Final -> Source -> UsageMaintenance chain adds its
	// entire authenticated maintenance_jobs cohort to temporal_frames inputs.
	for _, family := range []string{"temporal_assertions", "temporal_frames", "temporal_reviews", "temporal_segments"} {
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
