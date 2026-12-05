package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeRebuildRepository interface {
	EnqueueKnowledgeRebuild(context.Context, string, *scopepolicy.Selector, domain.KnowledgeRebuild, *maintenance.Registry, scopepolicy.Admission) (domain.KnowledgeRebuildReceipt, error)
	ProposeKnowledgeRebuild(context.Context, string, *scopepolicy.Selector, domain.KnowledgeRebuildProposal, *maintenance.Registry, scopepolicy.Admission) (domain.KnowledgeReceipt, error)
}

func (s *AuthorizedService) rebuildOwner(ctx context.Context) (string, error) {
	p, e := s.principal(ctx)
	if e != nil {
		return "", e
	}
	owner, e := s.auth.Owner(ctx)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if e != nil || !owner {
		return "", domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	return p, nil
}
func (s *AuthorizedService) EnqueueKnowledgeRebuild(ctx context.Context, selector *scopepolicy.Selector, r domain.KnowledgeRebuild) (domain.KnowledgeRebuildReceipt, error) {
	var zero domain.KnowledgeRebuildReceipt
	p, e := s.rebuildOwner(ctx)
	if e != nil {
		return zero, e
	}
	r, e = domain.NormalizeKnowledgeRebuild(r)
	if e != nil {
		return zero, e
	}
	if e = s.admit(ctx, r); e != nil {
		return zero, e
	}
	repo, ok := s.repo.(knowledgeRebuildRepository)
	if !ok || s.maintenance == nil {
		return zero, domain.Fail("not_available", "Knowledge rebuild is unavailable")
	}
	return repo.EnqueueKnowledgeRebuild(ctx, p, selector, r, s.maintenance, s.admitFinal)
}
func (s *AuthorizedService) ProposeKnowledgeRebuild(ctx context.Context, selector *scopepolicy.Selector, r domain.KnowledgeRebuildProposal) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
	p, e := s.rebuildOwner(ctx)
	if e != nil {
		return zero, e
	}
	if r.Version != 1 || domain.ValidateID(r.CommandID) != nil {
		return zero, domain.Invalid("invalid Knowledge rebuild proposal")
	}
	if e = s.admit(ctx, r); e != nil {
		return zero, e
	}
	repo, ok := s.repo.(knowledgeRebuildRepository)
	if !ok || s.maintenance == nil {
		return zero, domain.Fail("not_available", "Knowledge rebuild is unavailable")
	}
	return repo.ProposeKnowledgeRebuild(ctx, p, selector, r, s.maintenance, s.admitFinal)
}
