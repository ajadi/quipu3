package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type evidenceAssessmentRepository interface {
	AcceptEvidenceAssessment(context.Context, string, *scopepolicy.Selector, domain.EvidenceAssessment, scopepolicy.Admission) (domain.EvidenceAssessmentReceipt, error)
}

type knowledgeEvidenceSupportRepository interface {
	DescribeKnowledgeEvidenceSupport(context.Context, string, *scopepolicy.Selector, domain.KnowledgeEvidenceSupportQuery) (domain.KnowledgeEvidenceSupportResult, error)
}

func (s *AuthorizedService) AcceptEvidenceAssessment(ctx context.Context, selector *scopepolicy.Selector, request domain.EvidenceAssessment) (domain.EvidenceAssessmentReceipt, error) {
	var zero domain.EvidenceAssessmentReceipt
	actor, err := s.principal(ctx)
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
	request, err = domain.NormalizeEvidenceAssessment(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector     `json:"selector"`
		Request  domain.EvidenceAssessment `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(evidenceAssessmentRepository)
	if !ok {
		return zero, domain.Fail("not_available", "evidence assessment is unavailable")
	}
	return repo.AcceptEvidenceAssessment(ctx, actor, selector, request, s.admitFinal)
}

func (s *AuthorizedService) DescribeKnowledgeEvidenceSupport(ctx context.Context, selector *scopepolicy.Selector, query domain.KnowledgeEvidenceSupportQuery) (domain.KnowledgeEvidenceSupportResult, error) {
	var zero domain.KnowledgeEvidenceSupportResult
	actor, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	query, err = domain.NormalizeKnowledgeSourceEchoQuery(query)
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(knowledgeEvidenceSupportRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Knowledge evidence support is unavailable")
	}
	return repo.DescribeKnowledgeEvidenceSupport(ctx, actor, selector, query)
}
