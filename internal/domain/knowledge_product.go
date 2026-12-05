package domain

// ExpectedRevision constrains the current head; it never requests history.
type KnowledgeProductQuery struct {
	Version          int    `json:"version"`
	KnowledgeID      string `json:"knowledge_id"`
	Product          string `json:"product"`
	ExpectedRevision int    `json:"expected_revision,omitempty"`
}

type KnowledgeProduct struct {
	Version   int           `json:"version"`
	Product   string        `json:"product"`
	Knowledge KnowledgeView `json:"knowledge"`
}

func NormalizeKnowledgeProductQuery(q KnowledgeProductQuery) (KnowledgeProductQuery, error) {
	if q.Version != KnowledgeVersion || ValidateID(q.KnowledgeID) != nil || q.ExpectedRevision < 0 || q.ExpectedRevision > MaxKnowledgeRevisions {
		return q, Invalid("invalid Knowledge product query")
	}
	switch q.Product {
	case "summary", "procedure", "cache":
		return q, nil
	default:
		return q, Invalid("invalid Knowledge product")
	}
}
