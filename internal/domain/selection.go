package domain

import "time"

const (
	KnowledgeSelectionVersion = 1
	MaxSelectionsPerActor     = 1000
	MaxSelectionsPerStore     = 10000
	MaxSelectionMembersBytes  = 16 << 10
	MaxSelectionSourcesBytes  = 8 << 10
)

// ConsumerClaim is bounded attribution, never authenticated identity or a grant.
type KnowledgeSelection struct {
	Version       int    `json:"version"`
	OutputID      string `json:"output_id"`
	CommandID     string `json:"command_id"`
	KnowledgeID   string `json:"knowledge_id"`
	Revision      int    `json:"revision"`
	ConsumerClaim string `json:"consumer_claim,omitempty"`
}

// Selected metadata is neither publication nor independent verification.
type KnowledgeSelectionReceipt struct {
	Version         int                          `json:"version"`
	OutputID        string                       `json:"output_id"`
	CommandID       string                       `json:"command_id"`
	Actor           string                       `json:"actor"`
	KnowledgeID     string                       `json:"knowledge_id"`
	Revision        int                          `json:"revision"`
	KnowledgeStatus string                       `json:"knowledge_status"`
	Selection       string                       `json:"selection"`
	Independence    string                       `json:"independence"`
	ConsumerClaim   string                       `json:"consumer_claim,omitempty"`
	Sources         []KnowledgeEvidenceReference `json:"sources"`
	RecordedAt      time.Time                    `json:"recorded_at"`
}

func NormalizeKnowledgeSelection(r KnowledgeSelection) (KnowledgeSelection, error) {
	if r.Version != KnowledgeSelectionVersion || ValidateID(r.OutputID) != nil ||
		ValidateID(r.CommandID) != nil || ValidateID(r.KnowledgeID) != nil ||
		r.OutputID == r.KnowledgeID || r.Revision < 1 || r.Revision > MaxKnowledgeRevisions ||
		len(r.ConsumerClaim) > 128 {
		return r, Invalid("invalid bounded Knowledge selection")
	}
	for _, c := range r.ConsumerClaim {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return r, Invalid("invalid Knowledge selection consumer claim")
		}
	}
	return r, nil
}
