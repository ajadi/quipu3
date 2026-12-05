package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type knowledgeRepository interface {
	DeriveKnowledge(context.Context, string, *scopepolicy.Selector, domain.KnowledgeDerive, scopepolicy.Admission) (domain.KnowledgeReceipt, error)
	AcceptKnowledge(context.Context, string, *scopepolicy.Selector, domain.KnowledgeAccept, scopepolicy.Admission) (domain.KnowledgeReceipt, error)
	DeliverKnowledge(context.Context, string, *scopepolicy.Selector, domain.KnowledgeQuery, func(context.Context, []byte) error) error
}

func (s *AuthorizedService) knowledgeRepository() (knowledgeRepository, error) {
	repo, ok := s.repo.(knowledgeRepository)
	if !ok {
		return nil, domain.Fail("not_available", "derived Knowledge is unavailable for this repository")
	}
	return repo, nil
}

func (s *AuthorizedService) DeriveKnowledge(ctx context.Context, selector *scopepolicy.Selector, request domain.KnowledgeDerive) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeKnowledgeDerive(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector  `json:"selector"`
		Request  domain.KnowledgeDerive `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.knowledgeRepository()
	if err != nil {
		return zero, err
	}
	return repo.DeriveKnowledge(ctx, principal, selector, request, s.admitFinal)
}

// Owner authority comes only from trusted authentication, never from proposal data.
func (s *AuthorizedService) AcceptKnowledge(ctx context.Context, selector *scopepolicy.Selector, request domain.KnowledgeAccept) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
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
	request, err = domain.NormalizeKnowledgeAccept(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector  `json:"selector"`
		Request  domain.KnowledgeAccept `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.knowledgeRepository()
	if err != nil {
		return zero, err
	}
	return repo.AcceptKnowledge(ctx, principal, selector, request, s.admitFinal)
}

// The sink must consume synchronously, honor its context, and not reenter the Store.
func (s *AuthorizedService) DeliverKnowledge(ctx context.Context, selector *scopepolicy.Selector, query domain.KnowledgeQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a Knowledge publication sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	query, err = domain.NormalizeKnowledgeQuery(query)
	if err != nil {
		return err
	}
	repo, err := s.knowledgeRepository()
	if err != nil {
		return err
	}
	return repo.DeliverKnowledge(ctx, principal, selector, query, sink)
}
