package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (s *AuthorizedService) DeliverGraphRelation(ctx context.Context, selector *scopepolicy.Selector, q domain.GraphQuery, sink func([]byte) error) error {
	return s.deliverGraph(ctx, selector, "relation_read", q, sink)
}

// DeliverGraphNeighbors returns a bounded one-hop relation projection. It does
// not perform the adaptive traversal owned by the graph expansion task.
func (s *AuthorizedService) DeliverGraphNeighbors(ctx context.Context, selector *scopepolicy.Selector, q domain.GraphQuery, sink func([]byte) error) error {
	return s.deliverGraph(ctx, selector, "graph_expand", q, sink)
}

// DeliverGraphExpansion provides automatically traversed, ranked evidence for
// context assembly. The caller selects seeds, never adjacency or policy grants.
func (s *AuthorizedService) DeliverGraphExpansion(ctx context.Context, selector *scopepolicy.Selector, q domain.GraphExpansion, sink func([]byte) error) error {
	q, err := domain.NormalizeGraphExpansion(q)
	if err != nil {
		return err
	}
	return s.Deliver(ctx, selector, "graph_expand", scopepolicy.Query{Expansion: &q}, sink)
}

func (s *AuthorizedService) deliverGraph(ctx context.Context, selector *scopepolicy.Selector, operation string, q domain.GraphQuery, sink func([]byte) error) error {
	q, err := domain.NormalizeGraphQuery(q)
	if err != nil {
		return err
	}
	return s.Deliver(ctx, selector, operation, scopepolicy.Query{IDs: []string{q.ObjectID}, Limit: q.Limit, Graph: &q.Window}, sink)
}
