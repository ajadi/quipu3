package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type contradictionRepository interface {
	Contradict(context.Context, string, *scopepolicy.Selector, domain.ContradictionCommand, scopepolicy.Admission) (domain.ContradictionReceipt, error)
}

func (s *AuthorizedService) Contradict(ctx context.Context, selector *scopepolicy.Selector, request domain.ContradictionCommand) (domain.ContradictionReceipt, error) {
	var zero domain.ContradictionReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeContradiction(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector       `json:"selector"`
		Request  domain.ContradictionCommand `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(contradictionRepository)
	if !ok {
		return zero, domain.Fail("not_available", "contradiction commands are not available for this repository")
	}
	return repo.Contradict(ctx, principal, selector, request, s.admitFinal)
}
