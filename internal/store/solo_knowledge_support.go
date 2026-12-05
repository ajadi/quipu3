package store

import "fmt"

// Privacy still covers every parent and source. Applicability follows only
// substantive/unknown dependencies; a reference alone is not causal support.
// The caller has already proved the bounded, exact-version lineage DAG.
func knowledgeWithdrawnSupport(root knowledgeMetadata) bool {
	nodes := make(map[string]knowledgeMetadata, len(root.ancestors)+1)
	key := func(m knowledgeMetadata) string { return fmt.Sprintf("%s/%d", m.id, m.revision) }
	nodes[key(root)] = root
	for _, ancestor := range root.ancestors {
		nodes[key(ancestor)] = ancestor
	}
	seen := make(map[string]bool, len(nodes))
	queue := []knowledgeMetadata{root}
	for len(queue) > 0 {
		m := queue[0]
		queue = queue[1:]
		if seen[key(m)] {
			continue
		}
		seen[key(m)] = true
		if m.withdrawn {
			return true
		}
		for _, source := range m.sources {
			if source.withdrawn && source.ref.Role != "reference_only" {
				return true
			}
		}
		for _, parent := range m.parents {
			if parent.Role == "reference_only" {
				continue
			}
			selected, ok := nodes[fmt.Sprintf("%s/%d", parent.KnowledgeID, parent.Revision)]
			if !ok {
				return true
			}
			queue = append(queue, selected)
		}
	}
	return false
}
