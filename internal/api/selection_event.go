package api

import (
	"context"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type selectionEventRepository interface {
	AssociateSelectionEvent(context.Context, string, *scopepolicy.Selector, domain.SelectionEvent, scopepolicy.Admission) (domain.SelectionEventReceipt, error)
}

func (s *AuthorizedService) AssociateSelectionEvent(ctx context.Context, selector *scopepolicy.Selector, request domain.SelectionEvent) (domain.SelectionEventReceipt, error) {
	var zero domain.SelectionEventReceipt
	actor, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeSelectionEvent(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector `json:"selector"`
		Request  domain.SelectionEvent `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(selectionEventRepository)
	if !ok {
		return zero, domain.Fail("not_available", "selection event association is unavailable")
	}
	return repo.AssociateSelectionEvent(ctx, actor, selector, request, s.admitFinal)
}
