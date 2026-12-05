package store

import (
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Reproject at every envelope fit: completeness and admitted conflict evidence
// can change when whole records are removed. Subject observations remain bound
// to their explicit queries, never to an Atom with a matching identity or text.
func refreshKnowledgeStateProjection(result *scopepolicy.Result) error {
	if result.KnowledgeState == nil {
		return nil
	}
	search := "unknown"
	if result.SearchPlan != nil {
		switch result.SearchPlan.State {
		case "complete", "partial":
			search = result.SearchPlan.State
		}
	}
	project := func(state domain.KnowledgeState, conflict string) (domain.KnowledgeState, error) {
		return domain.ProjectKnowledgeState(domain.KnowledgeStateObservation{
			Evidence: state.Evidence, Support: state.Support, Acceptance: state.Acceptance,
			Freshness: state.Freshness, Conflict: conflict, Applicability: state.Applicability,
			Search: search,
		})
	}
	for i := range result.KnowledgeState.Subjects {
		assessment := &result.KnowledgeState.Subjects[i]
		state, err := project(assessment.State, assessment.State.Conflict)
		if err != nil {
			return err
		}
		assessment.State = state
	}
	admitted := make(map[string]bool, len(result.Records))
	for _, record := range result.Records {
		admitted[record.Atom.ID] = true
	}
	conflicts := map[string]bool{}
	for _, edge := range result.Records {
		if edge.RelationType != "contradicts" || len(edge.Endpoints) != 2 ||
			!admitted[edge.Endpoints[0]] || !admitted[edge.Endpoints[1]] {
			continue
		}
		conflicts[edge.Atom.ID], conflicts[edge.Endpoints[0]], conflicts[edge.Endpoints[1]] = true, true, true
	}
	graphComplete := false
	if search == "complete" && result.Expansion != nil && result.Expansion.Complete {
		for _, stage := range result.SearchPlan.Stages {
			if stage.Stage == "graph" {
				graphComplete = true
				break
			}
		}
	}
	for i := range result.Records {
		record := &result.Records[i]
		if record.KnowledgeState == nil {
			continue
		}
		conflict := "unknown"
		if conflicts[record.Atom.ID] {
			conflict = "observed"
		} else if graphComplete {
			conflict = "none_observed"
		}
		state, err := project(*record.KnowledgeState, conflict)
		if err != nil {
			return err
		}
		record.KnowledgeState = &state
	}
	return nil
}
