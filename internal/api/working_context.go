package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type WorkingContextWriterRepository interface {
	SaveWorkingContext(context.Context, string, retrieval.WorkingContextCommand, scopepolicy.Admission) (retrieval.WorkingContextReceipt, error)
}

type WorkingContextResumeRepository interface {
	DeliverWorkingContext(context.Context, string, retrieval.WorkingContextResume, func(context.Context, []byte) error) error
}

func (s *AuthorizedService) SaveWorkingContext(ctx context.Context, request retrieval.WorkingContextCommand) (retrieval.WorkingContextReceipt, error) {
	var zero retrieval.WorkingContextReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = retrieval.NormalizeWorkingContextCommand(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, request); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(WorkingContextWriterRepository)
	if !ok {
		return zero, domain.Fail("not_available", "working context writer is unavailable")
	}
	return repo.SaveWorkingContext(ctx, principal, request, s.admitFinal)
}

func (s *AuthorizedService) DeliverWorkingContext(ctx context.Context, request retrieval.WorkingContextResume, sink func(context.Context, []byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	request, err = retrieval.NormalizeWorkingContextResume(request)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("working context publication sink is required")
	}
	repo, ok := s.repo.(WorkingContextResumeRepository)
	if !ok {
		return domain.Fail("not_available", "working context resume is unavailable")
	}
	return repo.DeliverWorkingContext(ctx, principal, request, sink)
}
