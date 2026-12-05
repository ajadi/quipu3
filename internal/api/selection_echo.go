package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type selectionEchoRepository interface {
	DescribeSelectionEcho(context.Context, string, *scopepolicy.Selector, domain.SelectionEchoQuery) (domain.SelectionEchoResult, error)
}

func (s *AuthorizedService) DescribeSelectionEcho(ctx context.Context, selector *scopepolicy.Selector, query domain.SelectionEchoQuery) (domain.SelectionEchoResult, error) {
	var zero domain.SelectionEchoResult
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	query, err = domain.NormalizeSelectionEchoQuery(query)
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(selectionEchoRepository)
	if !ok {
		return zero, domain.Fail("not_available", "selection echo is unavailable for this repository")
	}
	return repo.DescribeSelectionEcho(ctx, principal, selector, query)
}
