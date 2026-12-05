package domain

import "time"

const (
	KnowledgeInvalidationVersion = 1
	MaxInvalidationBatch         = 16
	MaxInvalidationOwnerCommands = 1000
	MaxInvalidationStoreCommands = 10000
)

// The cursor and execution authority are private Core state, never request data.
type KnowledgeInvalidationSweep struct {
	Version       int    `json:"version"`
	CommandID     string `json:"command_id"`
	AssertionID   string `json:"assertion_id"`
	SourceVersion int    `json:"source_version"`
	BatchSize     int    `json:"batch_size"`
}

type KnowledgeInvalidationParticipant struct {
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
	Stale       bool   `json:"stale"`
}

// This records an authorized batch, not global completion or continuing freshness.
type KnowledgeInvalidationReceipt struct {
	Version       int                                `json:"version"`
	CommandID     string                             `json:"command_id"`
	AssertionID   string                             `json:"assertion_id"`
	SourceVersion int                                `json:"source_version"`
	Participants  []KnowledgeInvalidationParticipant `json:"participants"`
	RecordedAt    time.Time                          `json:"recorded_at"`
}

func NormalizeKnowledgeInvalidationSweep(r KnowledgeInvalidationSweep) (KnowledgeInvalidationSweep, error) {
	if r.BatchSize == 0 {
		r.BatchSize = MaxInvalidationBatch
	}
	if r.Version != KnowledgeInvalidationVersion || ValidateID(r.CommandID) != nil || ValidateID(r.AssertionID) != nil ||
		r.SourceVersion < 1 || r.SourceVersion > MaxKnowledgeRevisions || r.BatchSize < 1 || r.BatchSize > MaxInvalidationBatch {
		return r, Invalid("invalid bounded Knowledge invalidation command")
	}
	return r, nil
}
