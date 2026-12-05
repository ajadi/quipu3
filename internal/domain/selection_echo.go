package domain

import (
	"slices"
	"time"
)

const (
	SelectionEchoVersion          = 1
	MaxSelectionEchoOutputs       = 8
	MaxSelectionEchoDirectRefs    = 128
	MaxSelectionEchoAssociations  = 16
	MaxSelectionEchoExpandedRefs  = 128
	MaxSelectionEchoResponseBytes = 64 << 10
)

type SelectionEchoQuery struct {
	Version   int      `json:"version"`
	OutputIDs []string `json:"output_ids"`
}

type SelectionEchoRoot struct {
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
}

type SelectionEchoRetelling struct {
	EvidenceID       string              `json:"evidence_id"`
	EvidenceVersion  int                 `json:"evidence_version"`
	OriginalOutputID string              `json:"original_output_id"`
	RecordedAt       time.Time           `json:"recorded_at"`
	Roots            []SelectionEchoRoot `json:"roots"`
	OutputIDs        []string            `json:"output_ids"`
}

type SelectionEchoRootGroup struct {
	EvidenceID      string   `json:"evidence_id"`
	EvidenceVersion int      `json:"evidence_version"`
	OutputIDs       []string `json:"output_ids"`
}

// Only proven retellings appear in known root groups. Unknown is never
// interpreted as independent or verified support.
type SelectionEchoResult struct {
	Version            int                         `json:"version"`
	Selections         []KnowledgeSelectionReceipt `json:"selections"`
	Retellings         []SelectionEchoRetelling    `json:"retellings"`
	UnknownEvidenceIDs []string                    `json:"unknown_evidence_ids"`
	KnownRootGroups    []SelectionEchoRootGroup    `json:"known_root_groups"`
	Independence       string                      `json:"independence"`
}

func NormalizeSelectionEchoQuery(q SelectionEchoQuery) (SelectionEchoQuery, error) {
	if q.Version != SelectionEchoVersion || len(q.OutputIDs) < 1 || len(q.OutputIDs) > MaxSelectionEchoOutputs {
		return q, Invalid("invalid bounded echo query")
	}
	q.OutputIDs = slices.Clone(q.OutputIDs)
	slices.Sort(q.OutputIDs)
	for i, id := range q.OutputIDs {
		if ValidateID(id) != nil || i > 0 && id == q.OutputIDs[i-1] {
			return q, Invalid("invalid unique echo output IDs")
		}
	}
	return q, nil
}
