package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type SearchPlanRepository interface {
	DeliverSearchPlan(context.Context, string, *scopepolicy.Selector, scopepolicy.Query, domain.SearchPlan, func(context.Context, []byte) error) error
}

// DeliverSearchPlan binds trusted identity and performs synchronous publication.
// It does not issue a queued handle or add capabilities to ordinary search.
// With search by meaning configured, the query is embedded here, before the
// repository takes its authority lock (meaningComposition.prepare).
func (s *AuthorizedService) DeliverSearchPlan(ctx context.Context, selector *scopepolicy.Selector, q scopepolicy.Query, plan domain.SearchPlan, sink func(context.Context, []byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	plan, err = domain.NormalizeSearchPlan(plan)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("search plan publication sink is required")
	}
	if s.meaning != nil {
		q, meaning := s.meaning.prepare(ctx, q)
		return s.meaning.repo.DeliverMeaningSearchPlan(ctx, principal, selector, q, plan, nil, meaning, sink)
	}
	repo, ok := s.repo.(SearchPlanRepository)
	if !ok {
		return domain.Fail("not_available", "search plan execution is unavailable")
	}
	return repo.DeliverSearchPlan(ctx, principal, selector, q, plan, sink)
}
