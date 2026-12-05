package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
)

type MemoryQueryRepository interface {
	DeliverMemoryQuery(context.Context, string, memoryquery.Request, func(context.Context, []byte) error) error
}

// DeliverMemoryQuery binds identity through trusted composition. The sink must
// synchronously finish publication under the repository fence and work deadline.
func (s *AuthorizedService) DeliverMemoryQuery(ctx context.Context, raw []byte, sink func(context.Context, []byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("publication sink is required")
	}
	request, err := memoryquery.Parse(raw)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(MemoryQueryRepository)
	if !ok {
		return domain.Fail("not_available", "Memory query is unavailable")
	}
	return repo.DeliverMemoryQuery(ctx, principal, request, sink)
}
