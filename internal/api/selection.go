package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeSelectionRepository interface {
	RecordKnowledgeSelection(context.Context, string, *scopepolicy.Selector, domain.KnowledgeSelection, scopepolicy.Admission) (domain.KnowledgeSelectionReceipt, error)
}

func (s *AuthorizedService) RecordKnowledgeSelection(ctx context.Context, selector *scopepolicy.Selector, request domain.KnowledgeSelection) (domain.KnowledgeSelectionReceipt, error) {
	var zero domain.KnowledgeSelectionReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeKnowledgeSelection(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector     `json:"selector"`
		Request  domain.KnowledgeSelection `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeSelectionRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Knowledge selection is unavailable for this repository")
	}
	return repo.RecordKnowledgeSelection(ctx, principal, selector, request, s.admitFinal)
}
