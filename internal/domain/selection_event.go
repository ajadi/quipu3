package domain

import "time"

const (
	SelectionEventVersion      = 1
	MaxSelectionEventsPerActor = 1000
	MaxSelectionEventsPerStore = 10000
	MaxSelectionEventMetadata  = 24 << 10
)

// An association is an authorized retelling claim, never verified support.
type SelectionEvent struct {
	Version         int    `json:"version"`
	CommandID       string `json:"command_id"`
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
	OutputID        string `json:"output_id"`
}

type SelectionEventReceipt struct {
	Version         int                             `json:"version"`
	Actor           string                          `json:"actor"`
	CommandID       string                          `json:"command_id"`
	EvidenceID      string                          `json:"evidence_id"`
	EvidenceVersion int                             `json:"evidence_version"`
	OutputID        string                          `json:"output_id"`
	Association     string                          `json:"association"`
	Independence    string                          `json:"independence"`
	Sources         []KnowledgeEvidenceReference    `json:"sources"`
	Roots           []KnowledgeSelectionLineageRoot `json:"roots"`
	RecordedAt      time.Time                       `json:"recorded_at"`
}

func NormalizeSelectionEvent(r SelectionEvent) (SelectionEvent, error) {
	if r.Version != SelectionEventVersion || r.EvidenceVersion != 1 || ValidateID(r.CommandID) != nil || ValidateID(r.EvidenceID) != nil || ValidateID(r.OutputID) != nil || r.EvidenceID == r.OutputID {
		return r, Invalid("invalid bounded selection event association")
	}
	return r, nil
}
