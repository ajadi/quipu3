package domain

import (
	"math"
	"slices"
)

type UsagePolicyCandidate struct {
	OutputID      string  `json:"output_id"`
	BaselineScore float64 `json:"baseline_score"`
}

type UsagePolicyQuery struct {
	Version        int                    `json:"version"`
	PolicyRevision string                 `json:"policy_revision"`
	Candidates     []UsagePolicyCandidate `json:"candidates"`
	Limit          int                    `json:"limit"`
}

type UsagePolicyResult struct {
	Version        int      `json:"version"`
	PolicyRevision string   `json:"policy_revision"`
	OutputIDs      []string `json:"output_ids"`
}

func NormalizeUsagePolicyQuery(q UsagePolicyQuery) (UsagePolicyQuery, error) {
	if q.PolicyRevision == "" {
		q.PolicyRevision = UsageFixedPolicy
	}
	if q.Version != UsageOutcomeVersion || !slices.Contains([]string{UsageFixedPolicy, UsageTiePolicy}, q.PolicyRevision) || len(q.Candidates) < 1 || len(q.Candidates) > MaxUsageEvaluationOutputs || q.Limit < 1 || q.Limit > len(q.Candidates) {
		return q, Invalid("invalid bounded usage policy query")
	}
	q.Candidates = slices.Clone(q.Candidates)
	seen := map[string]bool{}
	for i, c := range q.Candidates {
		if ValidateID(c.OutputID) != nil || math.IsNaN(c.BaselineScore) || math.IsInf(c.BaselineScore, 0) || seen[c.OutputID] || i > 0 && c.BaselineScore > q.Candidates[i-1].BaselineScore {
			return q, Invalid("invalid fixed baseline ordering")
		}
		seen[c.OutputID] = true
	}
	return q, nil
}

// ApplyUsagePolicy consumes already-authorized summaries, never caller-supplied
// utility. Unknown slots stay anchored; stable sorting known slots avoids a
// non-transitive comparator between known utility and unknown baseline order.
func ApplyUsagePolicy(q UsagePolicyQuery, admitted map[string]UsageOutcomeSummary) (UsagePolicyResult, error) {
	q, err := NormalizeUsagePolicyQuery(q)
	if err != nil {
		return UsagePolicyResult{}, err
	}
	if q.PolicyRevision == UsageTiePolicy {
		for start := 0; start < len(q.Candidates); {
			end := start + 1
			for end < len(q.Candidates) && q.Candidates[end].BaselineScore == q.Candidates[start].BaselineScore {
				end++
			}
			var slots []int
			var known []UsagePolicyCandidate
			for i := start; i < end; i++ {
				if admitted[q.Candidates[i].OutputID].Utility() != nil {
					slots = append(slots, i)
					known = append(known, q.Candidates[i])
				}
			}
			slices.SortStableFunc(known, func(a, b UsagePolicyCandidate) int {
				ua, ub := *admitted[a.OutputID].Utility(), *admitted[b.OutputID].Utility()
				if ua > ub {
					return -1
				}
				if ua < ub {
					return 1
				}
				return 0
			})
			for i, slot := range slots {
				q.Candidates[slot] = known[i]
			}
			start = end
		}
	}
	out := UsagePolicyResult{Version: UsageOutcomeVersion, PolicyRevision: q.PolicyRevision, OutputIDs: make([]string, q.Limit)}
	for i := range out.OutputIDs {
		out.OutputIDs[i] = q.Candidates[i].OutputID
	}
	return out, nil
}
