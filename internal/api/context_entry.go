package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

type ContextEntryRepository interface {
	ValidateContextEntry(context.Context, string, contextpolicy.Entry) error
}

// PrepareContext validates authorization before reporting unavailable assembly.
// Downstream packet composition must retain the same current-authority fence.
func (s *AuthorizedService) PrepareContext(ctx context.Context, raw []byte) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	entry, err := contextpolicy.ParseEntry(raw)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(ContextEntryRepository)
	if !ok {
		return domain.Fail("not_available", "context entry is unavailable")
	}
	if err = repo.ValidateContextEntry(ctx, principal, entry); err != nil {
		return err
	}
	return domain.Fail("not_available", "Context Packet assembly is unavailable")
}
