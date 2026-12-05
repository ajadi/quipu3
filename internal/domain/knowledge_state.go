package domain

import "slices"

const KnowledgeStateVersion = "knowledge-state-v1"

// KnowledgeState describes authorized observations, not a semantic truth verdict.
// It carries no content, source identity, restricted count or numeric confidence.
type KnowledgeState struct {
	Schema        string `json:"schema"`
	Evidence      string `json:"evidence"`
	Support       string `json:"support"`
	Acceptance    string `json:"acceptance"`
	Freshness     string `json:"freshness"`
	Conflict      string `json:"conflict"`
	Applicability string `json:"applicability"`
	Search        string `json:"search"`
	Hint          string `json:"hint"`
}

// KnowledgeStateObservation is an internal projection input. Publication code
// must derive it from completely authorized metadata; it is not a client request.
// Empty dimensions mean unknown. Acceptance/support never establish truth.
type KnowledgeStateObservation struct {
	Evidence      string
	Support       string
	Acceptance    string
	Freshness     string
	Conflict      string
	Applicability string
	Search        string
}

func ProjectKnowledgeState(o KnowledgeStateObservation) (KnowledgeState, error) {
	s := KnowledgeState{Schema: KnowledgeStateVersion, Evidence: o.Evidence,
		Support: o.Support, Acceptance: o.Acceptance, Freshness: o.Freshness,
		Conflict: o.Conflict, Applicability: o.Applicability, Search: o.Search}
	for _, dimension := range []struct {
		value   *string
		allowed []string
	}{
		{&s.Evidence, []string{"available", "missing", "unknown"}},
		{&s.Support, []string{"supported", "unsupported", "unknown"}},
		{&s.Acceptance, []string{"accepted", "proposed", "unknown"}},
		{&s.Freshness, []string{"current", "stale", "unknown"}},
		{&s.Conflict, []string{"observed", "none_observed", "unknown"}},
		{&s.Applicability, []string{"applicable", "outside_interval", "unknown"}},
		{&s.Search, []string{"complete", "partial", "unknown"}},
	} {
		if *dimension.value == "" {
			*dimension.value = "unknown"
		}
		if !slices.Contains(dimension.allowed, *dimension.value) {
			return KnowledgeState{}, Invalid("invalid KnowledgeState observation")
		}
	}
	s.Hint = "verify"
	switch {
	case s.Evidence != "available" || s.Support != "supported" || s.Applicability == "outside_interval":
		s.Hint = "insufficient"
	case s.Acceptance == "accepted" && s.Freshness == "current" && s.Conflict == "none_observed" && s.Applicability == "applicable" && s.Search == "complete":
		s.Hint = "use"
	}
	return s, nil
}
