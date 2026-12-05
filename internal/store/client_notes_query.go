package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type clientNotesQuery struct {
	token, project string
	grant          clientGrant
	semantic       *notesSemantic
	trace          *reportedSearchTrace
}

// notesSemantic is the optional RAM-only semantic fill. The lookup is called
// only for heads that already passed authorization and the result budget.
type notesSemantic struct {
	query  []float32
	lookup func(owner, project, evidence string) ([]float32, bool)
}

// DeliverClientNotesQuery reuses the bounded Assertion/Evidence query and its
// publication fence. The credential fixes both owner and one project; no caller
// identity, related scopes, own-user fallback or accepted Knowledge is exposed.
func (s *Store) DeliverClientNotesQuery(ctx context.Context, token, project string, request memoryquery.Request, sink func(context.Context, []byte) error) error {
	return s.DeliverClientNotesSemanticQuery(ctx, token, project, request, nil, nil, sink)
}

// DeliverClientNotesSemanticQuery is DeliverClientNotesQuery plus an optional
// semantic fill: after the exact and lexical stages, remaining result slots
// are filled with the authorized current heads nearest to query. A nil query
// or lookup is exactly DeliverClientNotesQuery.
func (s *Store) DeliverClientNotesSemanticQuery(ctx context.Context, token, project string, request memoryquery.Request, query []float32, lookup func(owner, project, evidence string) ([]float32, bool), sink func(context.Context, []byte) error) error {
	if token == "" || request.Selector.CurrentProject != project || len(request.Selector.RelatedScopes) != 0 {
		return domain.Fail("policy_rejected", "client notes require their single granted project")
	}
	client := &clientNotesQuery{token: token, project: project}
	if len(query) != 0 && lookup != nil {
		client.semantic = &notesSemantic{query: query, lookup: lookup}
	}
	return s.deliverMemoryQuery(ctx, "", request, sink, client)
}

func (s *Store) memoryQueryAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, client *clientNotesQuery) (scopepolicy.Snapshot, knowledgeAccess, error) {
	if client == nil {
		return s.selectedReadAuthority(ctx, tx, principal, selector)
	}
	var access knowledgeAccess
	grant, err := s.validClientGrant(ctx, tx, client.token, client.project, "read", time.Now().UTC())
	if err != nil {
		return scopepolicy.Snapshot{}, access, err
	}
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return snapshot, access, err
	}
	issued := time.Now().UTC()
	access.expires = time.UnixMicro(grant.Expires).UTC()
	for _, operation := range []string{"search", "get"} {
		decision, e := snapshot.ResolveProjectOnly(grant.Owner, selector, operation, issued)
		if e != nil {
			return snapshot, access, e
		}
		if _, ok := decision.Grants[client.project]; !ok {
			return snapshot, access, domain.Fail("policy_rejected", "client notes project read unavailable")
		}
		access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
		if decision.ExpiresAt.Before(access.expires) {
			access.expires = decision.ExpiresAt
		}
	}
	client.grant = grant
	return snapshot, access, nil
}
