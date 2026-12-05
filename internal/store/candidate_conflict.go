package store

import (
	"context"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Conflict selection reuses the original candidate read and publication fence.
// It is read-only; proposals cannot confer mutation authority.
type conflictCandidateAccess struct{ semantic *semanticCandidateAccess }

func (s *Store) PrepareConflictCandidates(ctx context.Context, principal string, selector *scopepolicy.Selector, adapter embed.Adapter, provider retrieval.CandidateCompatibilityProvider, config retrieval.CandidateSemanticConfig) (retrieval.CandidateConflictReadAccess, error) {
	access, err := s.PrepareSemanticCandidateDedup(ctx, principal, selector, adapter, provider, config)
	if err != nil {
		return nil, err
	}
	return &conflictCandidateAccess{semantic: access.(*semanticCandidateAccess)}, nil
}

func (a *conflictCandidateAccess) Publish(ctx context.Context, sink func(context.Context) error) error {
	return a.semantic.Publish(ctx, sink)
}

func (a *conflictCandidateAccess) Read(parent context.Context, q domain.CandidateDedupQuery) (_ retrieval.CandidateConflictResult, retErr error) {
	original := a.semantic.original
	zero := retrieval.CandidateConflictResult{}
	defer func() {
		retErr = original.failure(parent, retErr)
		original.access.store.recordAuthorizationDenial(retErr)
	}()
	q, err := domain.NormalizeSemanticCandidates(q)
	if err != nil {
		return zero, err
	}
	ctx, cancel := original.bounded(parent)
	defer cancel()
	original.access.store.authority.RLock()
	defer original.access.store.authority.RUnlock()
	if err := original.current(ctx); err != nil {
		return zero, err
	}
	loaded, err := original.readCurrent(ctx, q)
	if err != nil {
		return zero, err
	}
	semantic, err := retrieval.SelectSemanticCandidates(ctx, loaded.Records, a.semantic.adapter, a.semantic.provider, a.semantic.config, original.current)
	if err != nil {
		return zero, err
	}
	return retrieval.ClassifySemanticConflicts(ctx, semantic, original.current)
}
