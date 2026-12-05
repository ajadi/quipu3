package domain

import "time"

// Continuation and completion remain private. Each receipt describes one batch.
type KnowledgeLineageSweep struct {
	Version     int    `json:"version"`
	CommandID   string `json:"command_id"`
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
	BatchSize   int    `json:"batch_size"`
}

type KnowledgeLineageSweepReceipt struct {
	Version      int                                `json:"version"`
	CommandID    string                             `json:"command_id"`
	KnowledgeID  string                             `json:"knowledge_id"`
	Revision     int                                `json:"revision"`
	Participants []KnowledgeInvalidationParticipant `json:"participants"`
	RecordedAt   time.Time                          `json:"recorded_at"`
}

func NormalizeKnowledgeLineageSweep(r KnowledgeLineageSweep) (KnowledgeLineageSweep, error) {
	if r.BatchSize == 0 {
		r.BatchSize = MaxInvalidationBatch
	}
	if r.Version != 1 || ValidateID(r.CommandID) != nil || ValidateID(r.KnowledgeID) != nil || r.Revision < 1 || r.Revision > MaxKnowledgeRevisions || r.BatchSize < 2 || r.BatchSize > MaxInvalidationBatch {
		return r, Invalid("invalid bounded Knowledge lineage command")
	}
	return r, nil
}
