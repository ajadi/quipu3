package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
)

type ContextPacketRepository interface {
	DeliverContextPacket(context.Context, string, contextpolicy.Entry, retrieval.ContextProfile, func(context.Context, []byte) error) error
}

// DeliverContextPacket uses the trusted bound identity and an explicit task
// profile. The unassembled generic gateway remains unchanged until TASK-045.
func (s *AuthorizedService) DeliverContextPacket(ctx context.Context, entry contextpolicy.Entry, profile retrieval.ContextProfile, sink func(context.Context, []byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if _, err = retrieval.NormalizeContextProfile(entry, profile); err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("Context Packet publication sink is required")
	}
	repo, ok := s.repo.(ContextPacketRepository)
	if !ok {
		return domain.Fail("not_available", "Context Packet assembly is unavailable")
	}
	return repo.DeliverContextPacket(ctx, principal, entry, profile, sink)
}
