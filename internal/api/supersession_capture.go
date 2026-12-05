package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type supersessionCaptureRepository interface {
	SupersedeWithCapturedHistory(context.Context, string, *scopepolicy.Selector, domain.SupersessionCommand, scopepolicy.Admission) (domain.SupersessionCaptureReceipt, error)
}

// SupersedeWithCapturedHistory atomically records a prospective history witness.
// Its receipt is scalar; this does not confer a historical disclosure capability.
func (s *AuthorizedService) SupersedeWithCapturedHistory(ctx context.Context, selector *scopepolicy.Selector, request domain.SupersessionCommand) (domain.SupersessionCaptureReceipt, error) {
	var zero domain.SupersessionCaptureReceipt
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
	repo, ok := s.repo.(supersessionCaptureRepository)
	if !ok {
		return zero, domain.Fail("not_available", "supersession history capture is not available for this repository")
	}
	return repo.SupersedeWithCapturedHistory(ctx, principal, selector, request, s.admitFinal)
}
