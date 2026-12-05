package domain

import "slices"

const (
	KnowledgeSelectionLineageVersion = 1
	MaxSelectionLineageOutputs       = 8
	MaxSelectionLineageRoots         = MaxSelectionLineageOutputs * MaxKnowledgeSources
	MaxSelectionLineageBytes         = 64 << 10
)

type KnowledgeSelectionLineageQuery struct {
	Version   int      `json:"version"`
	OutputIDs []string `json:"output_ids"`
}

// Root groups trace original selections; they do not classify independent support.
type KnowledgeSelectionLineageRoot struct {
	EvidenceID  string   `json:"evidence_id"`
	EvidenceVer int      `json:"evidence_version"`
	OutputIDs   []string `json:"output_ids"`
}

type KnowledgeSelectionLineage struct {
	Version      int                             `json:"version"`
	Receipts     []KnowledgeSelectionReceipt     `json:"receipts"`
	Roots        []KnowledgeSelectionLineageRoot `json:"roots"`
	Independence string                          `json:"independence"`
}

func NormalizeKnowledgeSelectionLineage(q KnowledgeSelectionLineageQuery) (KnowledgeSelectionLineageQuery, error) {
	if q.Version != KnowledgeSelectionLineageVersion || len(q.OutputIDs) < 1 || len(q.OutputIDs) > MaxSelectionLineageOutputs {
		return q, Invalid("invalid bounded selection lineage query")
	}
	q.OutputIDs = slices.Clone(q.OutputIDs)
	slices.Sort(q.OutputIDs)
	for i, id := range q.OutputIDs {
		if ValidateID(id) != nil || i > 0 && q.OutputIDs[i-1] == id {
			return q, Invalid("invalid unique selection lineage output IDs")
		}
	}
	return q, nil
}
