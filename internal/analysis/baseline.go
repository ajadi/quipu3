package analysis

import "context"

var rulesIdentity = Identity{Provider: "rules", Model: "deterministic", Export: "rules/v1", Configuration: "rules/v1"}

// Rules preserves uncertainty rather than inferring natural-language truth.
// Reranking is an identity permutation; unsupported classifications abstain.
// Policy owners may inject their independently accepted deterministic rules.
// TASK-047 remains owner of structured conflict classification and routing.
type Rules struct{}

func (Rules) Identity() Identity { return rulesIdentity }

func (Rules) Analyze(ctx context.Context, q Request) (Proposal, error) {
	if err := ctx.Err(); err != nil {
		return Proposal{}, err
	}
	p := Proposal{Version: Version, Function: q.Function, Status: "abstain", Identity: rulesIdentity, Evidence: []Reference{}}
	if q.Function == Rerank {
		p.Status = "proposal"
		for _, s := range q.Sources {
			p.Order = append(p.Order, Reference{s.ID, s.Revision})
		}
		p.Evidence = append([]Reference(nil), p.Order...)
	}
	return p, nil
}
