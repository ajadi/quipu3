package domain

import "time"

const (
	KnowledgeSourceEchoVersion   = 1
	MaxKnowledgeSourceEchoEvents = 16
	MaxKnowledgeSourceEchoPaths  = 256
	MaxKnowledgeSourceEchoBytes  = 64 << 10
)

type KnowledgeSourceEchoQuery struct {
	Version          int    `json:"version"`
	KnowledgeID      string `json:"knowledge_id"`
	ExpectedRevision int    `json:"expected_revision"`
}

type KnowledgeSourceEchoAssociation struct {
	EvidenceID       string                       `json:"evidence_id"`
	EvidenceVersion  int                          `json:"evidence_version"`
	OriginalOutputID string                       `json:"original_output_id"`
	RecordedAt       time.Time                    `json:"recorded_at"`
	OriginalSources  []KnowledgeEvidenceReference `json:"original_sources"`
}

// The two roles are recorded facts. Neither their combination nor the count of
// paths is a claim of independent support or semantic verification.
type KnowledgeSourceEchoPath struct {
	SourceAssertionID        string `json:"source_assertion_id"`
	SourceAssertionVersion   int    `json:"source_assertion_version"`
	SourceRole               string `json:"source_role"`
	EventEvidenceID          string `json:"event_evidence_id,omitempty"`
	OriginalAssertionID      string `json:"original_assertion_id,omitempty"`
	OriginalAssertionVersion int    `json:"original_assertion_version,omitempty"`
	OriginalRole             string `json:"original_role,omitempty"`
}

type KnowledgeSourceEchoRootGroup struct {
	EvidenceID      string                    `json:"evidence_id"`
	EvidenceVersion int                       `json:"evidence_version"`
	Paths           []KnowledgeSourceEchoPath `json:"paths"`
}

type KnowledgeSourceEchoResult struct {
	Version         int                              `json:"version"`
	KnowledgeID     string                           `json:"knowledge_id"`
	Revision        int                              `json:"revision"`
	Status          string                           `json:"status"`
	RecordedAt      time.Time                        `json:"recorded_at"`
	Sources         []KnowledgeEvidenceReference     `json:"sources"`
	Associations    []KnowledgeSourceEchoAssociation `json:"associations"`
	KnownRootGroups []KnowledgeSourceEchoRootGroup   `json:"known_root_groups"`
	UnknownSources  []KnowledgeEvidenceReference     `json:"unknown_sources"`
	Independence    string                           `json:"independence"`
}

func NormalizeKnowledgeSourceEchoQuery(q KnowledgeSourceEchoQuery) (KnowledgeSourceEchoQuery, error) {
	if q.Version != KnowledgeSourceEchoVersion || ValidateID(q.KnowledgeID) != nil || q.ExpectedRevision < 1 || q.ExpectedRevision > MaxKnowledgeRevisions {
		return q, Invalid("invalid current Knowledge source echo query")
	}
	return q, nil
}
