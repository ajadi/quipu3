package store

import (
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

// Identity-only canonical witnesses are shared by admission and erasure. Roles,
// verification methods and receipts stay in the single scrubbed payload.
func usageOutcomeDependencyBinding(deps []erasureObjectKey) ([]erasureObjectKey, string, error) {
	deps = slices.Clone(deps)
	slices.SortFunc(deps, erasureKeyOrder)
	deps = slices.Compact(deps)
	if len(deps) == 0 || len(deps) > 512 {
		return nil, "", erasureBound()
	}
	for _, dep := range deps {
		if domain.ValidateID(dep.ID) != nil || dep.Revision < 1 || dep.Revision > domain.MaxKnowledgeRevisions ||
			!slices.Contains([]string{"evidence", "assertion", "knowledge", "selection", "selection_event"}, dep.Kind) ||
			(dep.Kind == "evidence" || dep.Kind == "selection" || dep.Kind == "selection_event") && dep.Revision != 1 {
			return nil, "", erasureNotFound()
		}
	}
	raw, err := json.Marshal(deps)
	if err != nil {
		return nil, "", err
	}
	return deps, knowledgeHash(raw), nil
}

func (p usageOutcomeProof) dependencies() ([]erasureObjectKey, string, error) {
	deps := []erasureObjectKey{{"evidence", p.event.EvidenceID, 1},
		{"selection", p.selection.OutputID, 1}}
	for _, m := range p.snapshot.metadata {
		for _, item := range append([]knowledgeMetadata{m}, m.ancestors...) {
			deps = append(deps, erasureObjectKey{"knowledge", item.id, int64(item.revision)})
			for _, source := range item.sources {
				deps = append(deps, erasureObjectKey{"assertion", source.ref.AssertionID, int64(source.ref.Version)},
					erasureObjectKey{"evidence", source.evidence, 1})
			}
		}
	}
	for id, association := range p.snapshot.associations {
		if association != nil {
			deps = append(deps, erasureObjectKey{"selection_event", id, 1}, erasureObjectKey{"selection", association.row.OutputID, 1})
		}
	}
	return usageOutcomeDependencyBinding(deps)
}
