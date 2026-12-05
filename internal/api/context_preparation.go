package api

import (
	"context"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

type ContextPreparationRepository interface {
	DeliverContextPreparation(context.Context, string, contextpolicy.Request, func(contextpolicy.Preparation) error) error
}

// DeliverContextPreparation serializes only inside the repository's current
// authority fence. The synchronous sink must complete publication before return.
func (s *AuthorizedService) DeliverContextPreparation(ctx context.Context, request contextpolicy.Request, sink func([]byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("publication sink is required")
	}
	if err = request.Validate(); err != nil {
		return err
	}
	repo, ok := s.repo.(ContextPreparationRepository)
	if !ok {
		return domain.Fail("not_available", "context preparation is unavailable")
	}
	return repo.DeliverContextPreparation(ctx, principal, request, func(result contextpolicy.Preparation) error {
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return sink(payload)
	})
}
