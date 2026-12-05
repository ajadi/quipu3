package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeSelectionLineageRepository interface {
	DescribeKnowledgeSelectionLineage(context.Context, string, *scopepolicy.Selector, domain.KnowledgeSelectionLineageQuery) (domain.KnowledgeSelectionLineage, error)
}

func (s *AuthorizedService) DescribeKnowledgeSelectionLineage(ctx context.Context, selector *scopepolicy.Selector, query domain.KnowledgeSelectionLineageQuery) (domain.KnowledgeSelectionLineage, error) {
	var zero domain.KnowledgeSelectionLineage
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	query, err = domain.NormalizeKnowledgeSelectionLineage(query)
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeSelectionLineageRepository)
	if !ok {
		return zero, domain.Fail("not_available", "selection lineage is unavailable for this repository")
	}
	return repo.DescribeKnowledgeSelectionLineage(ctx, principal, selector, query)
}
