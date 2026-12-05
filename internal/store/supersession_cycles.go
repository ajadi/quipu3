package store

import (
	"context"
	"database/sql"
	"sort"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	supersessionMaxObjects = 1024
	supersessionMaxEdges   = 1024
	supersessionMaxDepth   = 128
)

func supersessionGraphUnavailable() error {
	return domain.Fail("policy_unavailable", "replacement graph is unavailable")
}

// Guard endpoints identify the weak component, never the direction. Managed
// immutable command roles establish direction only after full binding checks.
func (s *Store) supersessionGraph(ctx context.Context, tx *sql.Tx, snapshot scopepolicy.Snapshot, read scopepolicy.Decision, oldID, newID string) error {
	return s.supersessionGraphPrepared(ctx, tx, nil, snapshot, read, oldID, newID)
}

func (s *Store) supersessionGraphPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, snapshot scopepolicy.Snapshot, read scopepolicy.Decision, oldID, newID string) (retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {

			retErr = err
		}
	}()
	nodes, edges, err := collectSupersessionComponent(ctx, snapshot, read, oldID, newID)
	if err != nil {
		return err
	}
	directed := map[string][]string{}
	for _, edge := range edges {
		if err := supersessionContextCurrent(ctx); err != nil {
			return err
		}
		c, err := readSupersessionMetadataPrepared(compositionQueryRow(ctx, tx, p, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", edge), p)
		if err != nil || verifySupersessionPrepared(ctx, tx, p, snapshot, c) != nil {
			return supersessionGraphUnavailable()
		}
		r := c.Receipt
		if len(directed[r.OldID]) != 0 {
			return supersessionGraphUnavailable()
		}
		directed[r.OldID] = []string{r.NewID}
	}
	directed[oldID] = append(directed[oldID], newID)
	return supersessionDirectedProof(ctx, nodes, directed)
}

// Complete bounded metadata collection precedes command/event interpretation.
// Collection is independently testable with retained legacy relations: a
// component over budget must refuse even before its managed witnesses are read.
func collectSupersessionComponent(ctx context.Context, snapshot scopepolicy.Snapshot, read scopepolicy.Decision, oldID, newID string) (map[string]bool, []string, error) {
	adjacent := map[string][]string{}
	for id, object := range snapshot.Objects {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if object.Guard.RelationType == "supersedes" {
			for _, endpoint := range object.Guard.Endpoints {
				adjacent[endpoint] = append(adjacent[endpoint], id)
			}
		}
	}
	for id := range adjacent {
		sort.Strings(adjacent[id])
	}
	type visit struct {
		id    string
		depth int
	}
	queue := []visit{{oldID, 0}, {newID, 0}}
	nodes := map[string]bool{oldID: true, newID: true}
	edges := map[string]bool{}
	for len(queue) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		v := queue[0]
		queue = queue[1:]
		if !supersessionPermission(read, v.id) {
			return nil, nil, supersessionGraphUnavailable()
		}
		for _, edge := range adjacent[v.id] {
			if edges[edge] {
				continue
			}
			if len(edges) >= supersessionMaxEdges || !supersessionPermission(read, edge) {
				return nil, nil, supersessionGraphUnavailable()
			}
			endpoints := snapshot.Objects[edge].Guard.Endpoints
			if len(endpoints) != 2 || endpoints[0] == endpoints[1] {
				return nil, nil, supersessionGraphUnavailable()
			}
			edges[edge] = true
			for _, id := range endpoints {
				if !nodes[id] {
					if len(nodes) >= supersessionMaxObjects || v.depth+1 > supersessionMaxDepth {
						return nil, nil, supersessionGraphUnavailable()
					}
					nodes[id] = true
					queue = append(queue, visit{id, v.depth + 1})
				}
			}
		}
	}
	ids := make([]string, 0, len(edges))
	for id := range edges {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return nodes, ids, nil
}

// Longest directed depth is separate from shortest weak-component distance.
// Memoization proves all components without repeatedly expanding shared tails.
func supersessionDirectedProof(ctx context.Context, nodes map[string]bool, edges map[string][]string) error {
	state := map[string]int{}
	longest := map[string]int{}
	var walk func(string, int) (int, error)
	walk = func(id string, depth int) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if depth > supersessionMaxDepth || state[id] == 1 {
			return 0, supersessionGraphUnavailable()
		}
		if state[id] == 2 {
			return longest[id], nil
		}
		state[id] = 1
		length := 0
		for _, next := range edges[id] {
			if !nodes[next] {
				return 0, supersessionGraphUnavailable()
			}
			tail, err := walk(next, depth+1)
			if err != nil {
				return 0, err
			}
			length = max(length, tail+1)
		}
		if length > supersessionMaxDepth {
			return 0, supersessionGraphUnavailable()
		}
		state[id], longest[id] = 2, length
		return length, nil
	}
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, err := walk(id, 0); err != nil {
			return err
		}
	}
	return nil
}
