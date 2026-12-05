package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeInvalidationRepository interface {
	SweepKnowledgeInvalidation(context.Context, string, *scopepolicy.Selector, domain.KnowledgeInvalidationSweep, scopepolicy.Admission) (domain.KnowledgeInvalidationReceipt, error)
}

// Sweep only projects stale state. Owner authority never replaces object/source grants.
func (s *AuthorizedService) SweepKnowledgeInvalidation(ctx context.Context, selector *scopepolicy.Selector, request domain.KnowledgeInvalidationSweep) (domain.KnowledgeInvalidationReceipt, error) {
	var zero domain.KnowledgeInvalidationReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	owner, err := s.auth.Owner(ctx)
	if current := ctx.Err(); current != nil {
		return zero, current
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	if err != nil || !owner {
		return zero, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	request, err = domain.NormalizeKnowledgeInvalidationSweep(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector             `json:"selector"`
		Request  domain.KnowledgeInvalidationSweep `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeInvalidationRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Knowledge invalidation is unavailable for this repository")
	}
	return repo.SweepKnowledgeInvalidation(ctx, principal, selector, request, s.admitFinal)
}
