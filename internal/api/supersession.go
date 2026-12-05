package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type supersessionRepository interface {
	Supersede(context.Context, string, *scopepolicy.Selector, domain.SupersessionCommand, scopepolicy.Admission) (domain.SupersessionReceipt, error)
}

func (s *AuthorizedService) Supersede(ctx context.Context, selector *scopepolicy.Selector, request domain.SupersessionCommand) (domain.SupersessionReceipt, error) {
	var zero domain.SupersessionReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeSupersession(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector      `json:"selector"`
		Request  domain.SupersessionCommand `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(supersessionRepository)
	if !ok {
		return zero, domain.Fail("not_available", "supersession commands are not available for this repository")
	}
	return repo.Supersede(ctx, principal, selector, request, s.admitFinal)
}
