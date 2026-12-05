package domain

import (
	"encoding/json"
	"time"
)

const (
	RepresentationVersion        = 1
	RepresentationPolicyID       = "lossless-payload"
	RepresentationPolicyVersion  = "1"
	MaxRepresentationSources     = 16
	MaxRepresentationSourceBytes = 48 << 10
	MaxRepresentationBodyBytes   = 128 << 10
	MaxRepresentationOutputBytes = 64 << 10
	MaxRepresentationsPerActor   = 1000
	MaxRepresentationsPerStore   = 10000
	RepresentationSummary        = "selection_summary"
	RepresentationDetail         = "applicable_detail"
	RepresentationLookup         = "source_lookup"
)

type RepresentationBudget struct {
	SourceReads int `json:"source_reads"`
	SourceBytes int `json:"source_bytes"`
	OutputBytes int `json:"output_bytes"`
}

type RepresentationBuild struct {
	Version          int                  `json:"version"`
	CommandID        string               `json:"command_id"`
	KnowledgeID      string               `json:"knowledge_id"`
	ExpectedRevision int                  `json:"expected_revision"`
	Budget           RepresentationBudget `json:"budget"`
}

type RepresentationQuery struct {
	Version          int    `json:"version"`
	KnowledgeID      string `json:"knowledge_id"`
	ExpectedRevision int    `json:"expected_revision"`
	Tier             string `json:"tier"`
}

type RepresentationReceipt struct {
	Version          int       `json:"version"`
	RepresentationID string    `json:"representation_id"`
	KnowledgeID      string    `json:"knowledge_id"`
	Revision         int       `json:"revision"`
	PolicyID         string    `json:"policy_id"`
	PolicyVersion    string    `json:"policy_version"`
	SourceReads      int       `json:"source_reads"`
	SourceBytes      int       `json:"source_bytes"`
	SummaryBytes     int       `json:"summary_bytes"`
	DetailBytes      int       `json:"detail_bytes"`
	SizeSavings      int       `json:"size_savings"`
	RebuildCount     int       `json:"rebuild_count"`
	RecordedAt       time.Time `json:"recorded_at"`
}

// Payload and reference retain the original canonical JSON. Actor and provenance
// are source claims; their inclusion never promotes them to trusted authority.
type RepresentationSummaryEntry struct {
	Source        KnowledgeEvidenceReference `json:"source"`
	EventType     string                     `json:"event_type"`
	TrustedSource string                     `json:"trusted_source"`
	StatementKind string                     `json:"statement_kind"`
	Actor         json.RawMessage            `json:"claimed_actor"`
	OccurredAt    string                     `json:"occurred_at"`
	Provenance    json.RawMessage            `json:"provenance"`
	Payload       json.RawMessage            `json:"payload,omitempty"`
	Reference     json.RawMessage            `json:"reference,omitempty"`
}

type RepresentationDetailEntry struct {
	Source   KnowledgeEvidenceReference `json:"source"`
	Envelope json.RawMessage            `json:"envelope"`
}

type RepresentationBody struct {
	Summary []RepresentationSummaryEntry `json:"selection_summary"`
	Detail  []RepresentationDetailEntry  `json:"applicable_detail"`
}

type RepresentationView struct {
	Version int                          `json:"version"`
	Tier    string                       `json:"tier"`
	Receipt RepresentationReceipt        `json:"receipt"`
	Sources []KnowledgeEvidenceReference `json:"source_links"`
	Summary []RepresentationSummaryEntry `json:"selection_summary,omitempty"`
	Detail  []RepresentationDetailEntry  `json:"applicable_detail,omitempty"`
}

func NormalizeRepresentationBuild(r RepresentationBuild) (RepresentationBuild, error) {
	if r.Version != RepresentationVersion || ValidateID(r.CommandID) != nil || ValidateID(r.KnowledgeID) != nil || r.ExpectedRevision < 1 || r.ExpectedRevision > MaxKnowledgeRevisions {
		return r, Invalid("invalid representation command")
	}
	limits := []struct {
		value   *int
		ceiling int
	}{{&r.Budget.SourceReads, MaxRepresentationSources}, {&r.Budget.SourceBytes, MaxRepresentationSourceBytes}, {&r.Budget.OutputBytes, MaxRepresentationOutputBytes}}
	for _, limit := range limits {
		if *limit.value < 0 || *limit.value > limit.ceiling {
			return r, Invalid("invalid representation budget")
		}
		if *limit.value == 0 {
			*limit.value = limit.ceiling
		}
	}
	return r, nil
}

func NormalizeRepresentationQuery(q RepresentationQuery) (RepresentationQuery, error) {
	if q.Version != RepresentationVersion || ValidateID(q.KnowledgeID) != nil || q.ExpectedRevision < 1 || q.ExpectedRevision > MaxKnowledgeRevisions || (q.Tier != RepresentationSummary && q.Tier != RepresentationDetail && q.Tier != RepresentationLookup) {
		return q, Invalid("invalid representation query")
	}
	return q, nil
}
