package store

// SourceInverse covers the complete Source10 cohort, including missing receipt
// addresses and previous source relations. Memory, Representation and Knowledge
// incoming composers already attach their transitive source readers to these
// inputs. State's receipt reader is reached through SourceInverse's intake_events
// output and the existing StateIdentity inverse. No final receipt JOIN is needed.
// This constructor certifies dependency routing only, never writer enrollment.
func erasureBasisProductionSourceReceiptsCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionHistoryCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "source_lifecycle_receipts", "source_retention_receipts":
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
