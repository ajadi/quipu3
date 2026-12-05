package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type semanticCandidateComposition struct {
	adapter  embed.Adapter
	provider retrieval.CandidateCompatibilityProvider
	config   retrieval.CandidateSemanticConfig
}

type semanticCandidateRepository interface {
	PrepareSemanticCandidateDedup(context.Context, string, *scopepolicy.Selector, embed.Adapter, retrieval.CandidateCompatibilityProvider, retrieval.CandidateSemanticConfig) (retrieval.CandidateSemanticReadAccess, error)
}

// NewAuthorizedWithSemanticCandidates opts in this instance through trusted code.
// The caller owns adapter/provider lifetime, synchronous cancellation-aware local
// execution and measured calibration approval. This does not register providers or
// change default/transport configuration. Identity/config validation runs inside
// bounded authorized Read, never through unbounded constructor callbacks.
func NewAuthorizedWithSemanticCandidates(repo AuthorizedRepository, auth Authenticator, policy WritePolicy, adapter embed.Adapter, provider retrieval.CandidateCompatibilityProvider, config retrieval.CandidateSemanticConfig) (*AuthorizedService, error) {
	s, err := NewAuthorized(repo, auth, policy)
	if err != nil {
		return nil, err
	}
	if adapter == nil || provider == nil {
		return nil, domain.Fail("not_available", "semantic candidate selection is unavailable")
	}
	s.semantic = &semanticCandidateComposition{adapter: adapter, provider: provider, config: config}
	return s, nil
}

type queuedSemanticCandidates struct {
	access retrieval.CandidateSemanticReadAccess
}

func (a *queuedSemanticCandidates) Read(ctx context.Context, q domain.CandidateDedupQuery) (retrieval.CandidateSemanticResult, error) {
	if err := ctx.Err(); err != nil {
		return retrieval.CandidateSemanticResult{}, err
	}
	q, err := domain.NormalizeSemanticCandidates(q)
	if err != nil {
		return retrieval.CandidateSemanticResult{}, err
	}
	return a.access.Read(ctx, q)
}

func (a *queuedSemanticCandidates) Publish(ctx context.Context, sink func(context.Context) error) error {
	return a.access.Publish(ctx, sink)
}

func (s *AuthorizedService) PrepareSemanticCandidates(ctx context.Context, selector *scopepolicy.Selector) (retrieval.CandidateSemanticReadAccess, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	composition := s.semantic
	repo, ok := s.repo.(semanticCandidateRepository)
	if composition == nil || !ok {
		return nil, domain.Fail("not_available", "semantic candidate selection is unavailable")
	}
	access, err := repo.PrepareSemanticCandidateDedup(ctx, principal, selector, composition.adapter, composition.provider, composition.config)
	if err != nil {
		return nil, err
	}
	if access == nil {
		return nil, domain.Fail("not_available", "semantic candidate selection is unavailable")
	}
	return &queuedSemanticCandidates{access: access}, nil
}

// DeliverSemanticCandidates serializes inside the original publication fence.
// Sinks must finish synchronously, honor actionCtx, never reenter repository or
// capability operations and never retain the payload beyond that decision.
func (s *AuthorizedService) DeliverSemanticCandidates(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.PrepareSemanticCandidates(ctx, selector)
	if err != nil {
		return err
	}
	result, err := access.Read(ctx, q)
	if err != nil {
		return err
	}
	return access.Publish(ctx, func(actionCtx context.Context) error {
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if len(payload) > domain.CandidateDedupMaxBytes {
			return domain.Fail("not_available", "semantic candidate selection is unavailable")
		}
		if err := actionCtx.Err(); err != nil {
			return err
		}
		if deadline, ok := actionCtx.Deadline(); !ok || !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return sink(actionCtx, payload)
	})
}
