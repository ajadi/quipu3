package domain

const MaxKnowledgeStateSubjects = 16

// Subjects are explicit requests, never inferred links to retrieved Atoms.
// Labels and observations cannot be supplied by clients.
type KnowledgeStateSubjectQuery struct {
	Kind      string          `json:"kind"`
	Knowledge *KnowledgeQuery `json:"knowledge,omitempty"`
	Temporal  *TemporalQuery  `json:"temporal,omitempty"`
}

type KnowledgeStateRequest struct {
	Schema   string                       `json:"schema"`
	Subjects []KnowledgeStateSubjectQuery `json:"subjects,omitempty"`
}

// Ordinal refers only to request position. No subject ID/existence is echoed.
type KnowledgeStateAssessment struct {
	Ordinal int            `json:"ordinal"`
	Kind    string         `json:"kind"`
	State   KnowledgeState `json:"state"`
}

type KnowledgeStateReport struct {
	Schema   string                     `json:"schema"`
	Subjects []KnowledgeStateAssessment `json:"subjects"`
}

func NormalizeKnowledgeStateRequest(request KnowledgeStateRequest) (KnowledgeStateRequest, error) {
	if request.Schema != KnowledgeStateVersion || len(request.Subjects) > MaxKnowledgeStateSubjects {
		return KnowledgeStateRequest{}, Invalid("unsupported KnowledgeState request")
	}
	// Never mutate caller-owned queries or their backing array.
	result := KnowledgeStateRequest{Schema: request.Schema, Subjects: make([]KnowledgeStateSubjectQuery, len(request.Subjects))}
	for i, subject := range request.Subjects {
		result.Subjects[i].Kind = subject.Kind
		switch {
		case subject.Kind == "knowledge" && subject.Knowledge != nil && subject.Temporal == nil:
			query, err := NormalizeKnowledgeQuery(*subject.Knowledge)
			if err != nil {
				return KnowledgeStateRequest{}, Invalid("invalid KnowledgeState subject")
			}
			result.Subjects[i].Knowledge = &query
		case subject.Kind == "temporal" && subject.Temporal != nil && subject.Knowledge == nil:
			query, err := NormalizeTemporalQuery(*subject.Temporal)
			if err != nil {
				return KnowledgeStateRequest{}, Invalid("invalid KnowledgeState subject")
			}
			result.Subjects[i].Temporal = &query
		default:
			return KnowledgeStateRequest{}, Invalid("invalid KnowledgeState subject")
		}
	}
	return result, nil
}
