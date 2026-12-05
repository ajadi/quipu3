package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type localKnowledgeAuditRepo interface {
	LocalKnowledgeAudit(context.Context, string, domain.KnowledgeAuditRequest, scopepolicy.Admission, func(context.Context, []byte) error) error
}
type clientKnowledgeAuditRepo interface {
	ClientKnowledgeAudit(context.Context, string, string, domain.KnowledgeAuditRequest, scopepolicy.Admission, func(context.Context, []byte) error) error
}

func (s *AuthorizedService) DeliverKnowledgeAudit(ctx context.Context, r domain.KnowledgeAuditRequest, sink func(context.Context, []byte) error) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("Knowledge audit requires a publication sink")
	}
	owner, err := s.principal(ctx)
	if err != nil {
		return err
	}
	current := func(work context.Context) error {
		actor, err := s.principal(work)
		if err != nil {
			return err
		}
		if actor != owner {
			return domain.Fail("policy_rejected", "authenticated session changed")
		}
		return s.soloOwnerOnly(work)
	}
	if err := current(ctx); err != nil {
		return err
	}
	repo, ok := s.repo.(localKnowledgeAuditRepo)
	if !ok {
		return domain.NotAvailable("Knowledge audit")
	}
	return repo.LocalKnowledgeAudit(ctx, owner, r, func(work context.Context, candidate json.RawMessage) error {
		if err := current(work); err != nil {
			return err
		}
		return s.admitFinal(work, candidate)
	}, func(work context.Context, payload []byte) error {
		if err := current(work); err != nil {
			return err
		}
		return sink(work, payload)
	})
}

func (s *ClientService) SupportsKnowledgeAudit() bool {
	_, ok := s.repo.(clientKnowledgeAuditRepo)
	return ok
}

func (s *ClientService) DeliverKnowledgeAudit(ctx context.Context, project string, r domain.KnowledgeAuditRequest, sink func(context.Context, []byte) error) error {
	if err := r.Validate(); err != nil {
		return err
	}
	token, err := s.token(ctx)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(clientKnowledgeAuditRepo)
	if !ok {
		return domain.NotAvailable("Knowledge audit")
	}
	return repo.ClientKnowledgeAudit(ctx, token, project, r, (&AuthorizedService{policy: s.policy}).admitFinal, sink)
}
