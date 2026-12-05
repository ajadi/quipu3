package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

type knowledgeLineageContextKey struct{}

func knowledgeParentsHash(parents []domain.KnowledgeParent) string {
	if parents == nil {
		parents = []domain.KnowledgeParent{}
	}
	raw, _ := json.Marshal(parents)
	return knowledgeHash(raw)
}

// Only scalar witnesses/edges are returned before authority, never ancestor bodies.
func knowledgeLoadParents(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) ([]domain.KnowledgeParent, error) {
	var count int
	var digest string
	if err := tx.QueryRowContext(ctx, "SELECT parent_count,parents_hash FROM knowledge_parent_bindings WHERE knowledge_id=? AND revision=?", m.id, m.revision).Scan(&count, &digest); err != nil || count < 0 || count > domain.MaxKnowledgeParents {
		return nil, knowledgeNotFound()
	}
	rows, err := tx.QueryContext(ctx, "SELECT parent_id,parent_revision,role FROM knowledge_parent_edges WHERE knowledge_id=? AND revision=? ORDER BY parent_id LIMIT 17", m.id, m.revision)
	if err != nil {
		return nil, err
	}
	parents := []domain.KnowledgeParent{}
	for rows.Next() {
		var p domain.KnowledgeParent
		if err = rows.Scan(&p.KnowledgeID, &p.Revision, &p.Role); err != nil {
			rows.Close()
			return nil, err
		}
		if domain.ValidateID(p.KnowledgeID) != nil || p.KnowledgeID == m.id || p.Revision < 1 || p.Revision > domain.MaxKnowledgeRevisions || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, p.Role) {
			rows.Close()
			return nil, knowledgeNotFound()
		}
		parents = append(parents, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(parents) != count || knowledgeParentsHash(parents) != digest {
		return nil, knowledgeNotFound()
	}
	// Body/edge agreement is checked only in the authorized body-loading path.
	// Mechanical invalidation and scalar retries must never query body columns.
	return parents, supersessionContextCurrent(ctx)
}

// The flattened root set is explicit, not a guess based on content similarity.
func knowledgeParentRootsMatch(child, parent knowledgeMetadata) bool {
	for _, root := range parent.sources {
		if !slices.ContainsFunc(child.sources, func(candidate knowledgeSource) bool {
			return candidate.ref.AssertionID == root.ref.AssertionID && candidate.ref.Version == root.ref.Version && candidate.evidence == root.evidence
		}) {
			return false
		}
	}
	return true
}

// Versioned nodes form a bounded DAG. No mutable current head is substituted for
// a selected parent; drift makes a child stale instead of silently retelling it.
func knowledgeResolveLineage(ctx context.Context, tx *sql.Tx, root *knowledgeMetadata, parents []domain.KnowledgeParent) error {
	root.parents = slices.Clone(parents)
	root.ancestors = nil
	root.lineageStale = false
	ctx = context.WithValue(ctx, knowledgeLineageContextKey{}, true)
	path := map[string]bool{root.id: true}
	seen := map[string]knowledgeMetadata{}
	maxDepth := map[string]int{}
	edges := 0
	var visit func(knowledgeMetadata, []domain.KnowledgeParent, int) error
	visit = func(child knowledgeMetadata, refs []domain.KnowledgeParent, depth int) error {
		if depth > domain.MaxKnowledgeGraphDepth {
			return knowledgeSaturated()
		}
		for _, ref := range refs {
			if err := supersessionContextCurrent(ctx); err != nil {
				return err
			}
			edges++
			if edges > domain.MaxKnowledgeGraphEdges {
				return knowledgeSaturated()
			}
			if path[ref.KnowledgeID] {
				return knowledgeNotFound()
			}
			key := fmt.Sprintf("%s/%d", ref.KnowledgeID, ref.Revision)
			parent, found := seen[key]
			if !found {
				if len(seen) >= domain.MaxKnowledgeGraphNodes-1 {
					return knowledgeSaturated()
				}
				var err error
				parent, err = loadKnowledgeMetadata(ctx, tx, ref.KnowledgeID, ref.Revision)
				if err != nil {
					return err
				}
				parent.parents, err = knowledgeLoadParents(ctx, tx, parent)
				if err != nil {
					return err
				}
				seen[key] = parent
				root.ancestors = append(root.ancestors, parent)
			}
			if !knowledgeParentRootsMatch(child, parent) {
				return knowledgeNotFound()
			}
			if parent.revision != parent.head || !knowledgeRootsCurrent(parent) {
				root.lineageStale = true
			}
			// Revisit a shared node only for a deeper path, preserving depth limits
			// without exponential traversal of diamond-shaped graphs.
			if previous, ok := maxDepth[key]; ok && previous >= depth {
				continue
			}
			maxDepth[key] = depth
			path[ref.KnowledgeID] = true
			if err := visit(parent, parent.parents, depth+1); err != nil {
				return err
			}
			delete(path, ref.KnowledgeID)
		}
		return nil
	}
	return visit(*root, parents, 1)
}

func knowledgeLineageProof(ctx context.Context, tx *sql.Tx, m *knowledgeMetadata) error {
	if ctx.Value(knowledgeLineageContextKey{}) != nil {
		return nil
	}
	parents, err := knowledgeLoadParents(ctx, tx, *m)
	if err != nil {
		return err
	}
	return knowledgeResolveLineage(ctx, tx, m, parents)
}

func knowledgePersistParents(ctx context.Context, tx *sql.Tx, id string, revision int, parents []domain.KnowledgeParent) error {
	for _, p := range parents {
		if _, err := tx.ExecContext(ctx, "INSERT INTO knowledge_parent_edges VALUES(?,?,?,?,?)", id, revision, p.KnowledgeID, p.Revision, p.Role); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO knowledge_parent_bindings VALUES(?,?,?,?)", id, revision, len(parents), knowledgeParentsHash(parents))
	return err
}
