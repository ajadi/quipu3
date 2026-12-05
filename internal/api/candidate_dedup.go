package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type candidateDedupRepository interface {
	PrepareCandidateDedup(context.Context, string, *scopepolicy.Selector) (retrieval.CandidateDedupReadAccess, error)
}

type queuedCandidateDedup struct {
	access retrieval.CandidateDedupReadAccess
}

func (q *queuedCandidateDedup) Read(ctx context.Context, query domain.CandidateDedupQuery) (retrieval.CandidateDedupResult, error) {
	if err := ctx.Err(); err != nil {
		return retrieval.CandidateDedupResult{}, err
	}
	query, err := domain.NormalizeCandidateDedup(query)
	if err != nil {
		return retrieval.CandidateDedupResult{}, err
	}
	return q.access.Read(ctx, query)
}

func (q *queuedCandidateDedup) Publish(ctx context.Context, sink func(context.Context) error) error {
	return q.access.Publish(ctx, sink)
}

// PrepareCandidateDedup exposes only the optional read-only capability. A
// prepared handle must not be used to publish outside its original policy fence.
func (s *AuthorizedService) PrepareCandidateDedup(ctx context.Context, selector *scopepolicy.Selector) (retrieval.CandidateDedupReadAccess, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	repo, ok := s.repo.(candidateDedupRepository)
	if !ok {
		return nil, domain.Fail("not_available", "candidate dedup is unavailable")
	}
	access, err := repo.PrepareCandidateDedup(ctx, principal, selector)
	if err != nil {
		return nil, err
	}
	if access == nil {
		return nil, domain.Fail("not_available", "candidate dedup is unavailable")
	}
	return &queuedCandidateDedup{access}, nil
}

// DeliverCandidateDedup serializes and publishes synchronously under the same
// current candidate policy that governed the read. Sinks must honor actionCtx,
// finish before returning and neither reenter the repository nor retain payload.
func (s *AuthorizedService) DeliverCandidateDedup(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.PrepareCandidateDedup(ctx, selector)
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
		if err := actionCtx.Err(); err != nil {
			return err
		}
		// A deadline timer can be scheduled later than its real deadline. Epoch
		// mutations are fenced; real time must also be checked after encoding.
		if deadline, ok := actionCtx.Deadline(); !ok || !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return sink(actionCtx, payload)
	})
}
