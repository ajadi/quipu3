package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type sourceLifecycleRepository interface {
	ApplySourceLifecycle(context.Context, string, *scopepolicy.Selector, domain.SourceLifecycle, scopepolicy.Admission) (domain.SourceLifecycleReceipt, error)
}

func (s *AuthorizedService) ApplySourceLifecycle(ctx context.Context, selector *scopepolicy.Selector, request domain.SourceLifecycle) (domain.SourceLifecycleReceipt, error) {
	var zero domain.SourceLifecycleReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	owner, err := s.auth.Owner(ctx)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	if err != nil || !owner {
		return zero, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	request, err = domain.NormalizeSourceLifecycle(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector  `json:"selector"`
		Request  domain.SourceLifecycle `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(sourceLifecycleRepository)
	if !ok {
		return zero, domain.Fail("not_available", "source lifecycle is unavailable")
	}
	return repo.ApplySourceLifecycle(ctx, principal, selector, request, s.admitFinal)
}
