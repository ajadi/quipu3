package api

import (
	"context"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeLineageSweepRepository interface {
	SweepKnowledgeLineage(context.Context, string, *scopepolicy.Selector, domain.KnowledgeLineageSweep, scopepolicy.Admission) (domain.KnowledgeLineageSweepReceipt, error)
}

func (s *AuthorizedService) SweepKnowledgeLineage(ctx context.Context, selector *scopepolicy.Selector, r domain.KnowledgeLineageSweep) (domain.KnowledgeLineageSweepReceipt, error) {
	var zero domain.KnowledgeLineageSweepReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	owner, err := s.auth.Owner(ctx)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if err != nil || !owner {
		return zero, domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	r, err = domain.NormalizeKnowledgeLineageSweep(r)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector        `json:"selector"`
		Request  domain.KnowledgeLineageSweep `json:"request"`
	}{selector, r}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeLineageSweepRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Knowledge lineage traversal is unavailable")
	}
	return repo.SweepKnowledgeLineage(ctx, principal, selector, r, s.admitFinal)
}
