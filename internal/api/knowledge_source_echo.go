package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeSourceEchoRepository interface {
	DescribeKnowledgeSourceEcho(context.Context, string, *scopepolicy.Selector, domain.KnowledgeSourceEchoQuery) (domain.KnowledgeSourceEchoResult, error)
}

func (s *AuthorizedService) DescribeKnowledgeSourceEcho(ctx context.Context, selector *scopepolicy.Selector, query domain.KnowledgeSourceEchoQuery) (domain.KnowledgeSourceEchoResult, error) {
	var zero domain.KnowledgeSourceEchoResult
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	query, err = domain.NormalizeKnowledgeSourceEchoQuery(query)
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeSourceEchoRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Knowledge source echo is unavailable for this repository")
	}
	return repo.DescribeKnowledgeSourceEcho(ctx, principal, selector, query)
}
