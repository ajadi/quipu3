package api

import (
	"context"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type supersessionTemporalRepository interface {
	SupersedeTemporal(context.Context, string, *scopepolicy.Selector, domain.SupersessionTemporalCommand, scopepolicy.Admission) (domain.SupersessionTemporalReceipt, error)
}

// SupersedeTemporal is an opt-in joint writer. A response-policy refusal can
// withhold an already committed receipt; it does not establish rollback.
func (s *AuthorizedService) SupersedeTemporal(ctx context.Context, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand) (domain.SupersessionTemporalReceipt, error) {
	var zero domain.SupersessionTemporalReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeSupersessionTemporal(request)
	if err != nil {
		return zero, err
	}
	if selector == nil {
		return zero, domain.Invalid("an explicit joint writer selector is required")
	}
	canonical := *selector
	canonical.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(canonical.RelatedScopes)
	if err = s.admit(ctx, struct {
		Selector scopepolicy.Selector               `json:"selector"`
		Request  domain.SupersessionTemporalCommand `json:"request"`
	}{canonical, request}); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	repo, ok := s.repo.(supersessionTemporalRepository)
	if !ok {
		return zero, domain.Fail("not_available", "supersession temporal composition is unavailable for this repository")
	}
	receipt, err := repo.SupersedeTemporal(ctx, principal, &canonical, request, s.admitFinal)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, receipt); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	return receipt, nil
}
