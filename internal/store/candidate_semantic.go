package store

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// No embedding: only the original read/publication capability is exposed.
type semanticCandidateAccess struct {
	original *candidateDedupAccess
	adapter  embed.Adapter
	provider retrieval.CandidateCompatibilityProvider
	config   retrieval.CandidateSemanticConfig
}

// PrepareSemanticCandidateDedup is trusted, explicit composition. Providers and
// calibration are supplied by the caller, never a request or authorization witness.
// The caller owns provider lifetime and measured approval; this factory installs no
// defaults and performs no unbounded model callbacks during construction.
func (s *Store) PrepareSemanticCandidateDedup(ctx context.Context, principal string, selector *scopepolicy.Selector, adapter embed.Adapter, provider retrieval.CandidateCompatibilityProvider, config retrieval.CandidateSemanticConfig) (retrieval.CandidateSemanticReadAccess, error) {
	if err := candidateDedupContextError(ctx); err != nil {
		return nil, err
	}
	if adapter == nil || provider == nil {
		return nil, domain.Fail("not_available", "semantic candidate selection is unavailable")
	}
	original, err := s.PrepareCandidateDedup(ctx, principal, selector)
	if err != nil {
		return nil, err
	}
	return &semanticCandidateAccess{original: original.(*candidateDedupAccess), adapter: adapter, provider: provider, config: config}, nil
}

func (a *semanticCandidateAccess) Read(ctx context.Context, q domain.CandidateDedupQuery) (retrieval.CandidateSemanticResult, error) {
	return a.original.selectSemantic(ctx, q, a.adapter, a.provider, a.config)
}

func (a *semanticCandidateAccess) Publish(ctx context.Context, sink func(context.Context) error) error {
	return a.original.Publish(ctx, sink)
}

// selectSemantic reuses the originally prepared read/publication capability;
// no classifier response/configuration can create or refresh that authority.
func (a *candidateDedupAccess) selectSemantic(parent context.Context, q domain.CandidateDedupQuery, adapter embed.Adapter, provider retrieval.CandidateCompatibilityProvider, config retrieval.CandidateSemanticConfig) (_ retrieval.CandidateSemanticResult, retErr error) {
	zero := retrieval.CandidateSemanticResult{}
	defer func() {
		retErr = a.failure(parent, retErr)
		a.access.store.recordAuthorizationDenial(retErr)
	}()
	q, err := domain.NormalizeSemanticCandidates(q)
	if err != nil {
		return zero, err
	}
	ctx, cancel := a.bounded(parent)
	defer cancel()
	a.access.store.authority.RLock()
	defer a.access.store.authority.RUnlock()
	if err := a.current(ctx); err != nil {
		return zero, err
	}
	loaded, err := a.readCurrent(ctx, q)
	if err != nil {
		return zero, err
	}
	return retrieval.SelectSemanticCandidates(ctx, loaded.Records, adapter, provider, config, a.current)
}
