package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type KnowledgeStateRepository interface {
	DeliverKnowledgeState(context.Context, string, *scopepolicy.Selector, scopepolicy.Query, domain.SearchPlan, domain.KnowledgeStateRequest, func(context.Context, []byte) error) error
}

// DeliverKnowledgeState binds trusted identity before validating optional
// observations. The repository derives states under the publication fence.
func (s *AuthorizedService) DeliverKnowledgeState(ctx context.Context, selector *scopepolicy.Selector, query scopepolicy.Query, plan domain.SearchPlan, request domain.KnowledgeStateRequest, sink func(context.Context, []byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	plan, err = domain.NormalizeSearchPlan(plan)
	if err != nil {
		return err
	}
	request, err = domain.NormalizeKnowledgeStateRequest(request)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("KnowledgeState publication sink is required")
	}
	if s.meaning != nil {
		query, meaning := s.meaning.prepare(ctx, query)
		return s.meaning.repo.DeliverMeaningSearchPlan(ctx, principal, selector, query, plan, &request, meaning, sink)
	}
	repo, ok := s.repo.(KnowledgeStateRepository)
	if !ok {
		return domain.Fail("not_available", "KnowledgeState execution is unavailable")
	}
	return repo.DeliverKnowledgeState(ctx, principal, selector, query, plan, request, sink)
}
