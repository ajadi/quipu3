package store

import (
	"context"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const candidateDedupTimeout = 10 * time.Second

// No embedding: a type assertion cannot recover the mutation capability.
type candidateDedupAccess struct{ access *authorizedAccess }

func (s *Store) PrepareCandidateDedup(ctx context.Context, principal string, selector *scopepolicy.Selector) (retrieval.CandidateDedupReadAccess, error) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, candidateDedupTimeout)
	defer cancel()
	if err := candidateDedupContextError(ctx); err != nil {
		return nil, err
	}
	access, err := s.Authorize(ctx, principal, selector, "candidate")
	if err != nil {
		if contextErr := candidateDedupContextError(ctx); contextErr != nil {
			return nil, contextErr
		}
		return nil, err
	}
	prepared := &candidateDedupAccess{access.(*authorizedAccess)}
	s.authority.RLock()
	err = prepared.current(ctx)
	s.authority.RUnlock()
	if err != nil {
		return nil, prepared.failure(parent, err)
	}
	return prepared, nil
}

func (a *candidateDedupAccess) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(candidateDedupTimeout)
	if a.access.decision.ExpiresAt.Before(deadline) {
		deadline = a.access.decision.ExpiresAt
	}
	return context.WithDeadline(ctx, deadline)
}

func (a *candidateDedupAccess) failure(parent context.Context, err error) error {
	if err != nil {
		if contextErr := candidateDedupContextError(parent); contextErr != nil {
			return contextErr
		}
	}
	if parent.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		if !time.Now().Before(a.access.decision.ExpiresAt) {
			return domain.Fail("policy_rejected", "authorization lease expired")
		}
		return domain.Fail("not_available", "candidate dedup execution budget reached")
	}
	return err
}

func (a *candidateDedupAccess) current(ctx context.Context) error {
	if err := candidateDedupContextError(ctx); err != nil {
		return err
	}
	err := a.access.current(ctx)
	if contextErr := candidateDedupContextError(ctx); contextErr != nil {
		return contextErr
	}
	return err
}

// Timer delivery can lag wall-clock deadlines, including an earlier parent
// deadline. Check actual time before/after waits and before returning a buffer.
func candidateDedupContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (a *candidateDedupAccess) Read(parent context.Context, q domain.CandidateDedupQuery) (_ retrieval.CandidateDedupResult, retErr error) {
	zero := retrieval.CandidateDedupResult{}
	defer func() {
		retErr = a.failure(parent, retErr)
		a.access.store.recordAuthorizationDenial(retErr)
	}()
	q, err := domain.NormalizeCandidateDedup(q)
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
	return a.readCurrent(ctx, q)
}

// readCurrent requires the original authority fence and a normalized query.
// Both stable-ID reads and internal compatibility use this same closure loader.
func (a *candidateDedupAccess) readCurrent(ctx context.Context, q domain.CandidateDedupQuery) (retrieval.CandidateDedupResult, error) {
	zero := retrieval.CandidateDedupResult{}
	// Filter each occurrence before any ID union, payload load or comparison.
	// Hidden/absent occurrences cannot consume visible-record or payload quotas.
	ids := make([]string, 0)
	seen := map[string]bool{}
	visible := make([]string, 0)
	for _, id := range q.IDs {
		permission, ok := a.access.decision.Permissions[id]
		if !ok {
			continue
		}
		if len(permission.Witnesses) > domain.CandidateDedupMaxMemberships {
			return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
		}
		visible = append(visible, id)
		if !seen[id] {
			if len(ids) >= domain.CandidateDedupMaxRecords {
				return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
			}
			ids = append(ids, id)
			seen[id] = true
		}
	}
	loaded, err := a.access.readIDs(ctx, ids, false)
	if err != nil {
		return zero, err
	}
	byID := map[string]scopepolicy.Record{}
	for i := range loaded.Records {
		if err := a.access.relationBasis(ctx, &loaded.Records[i]); err != nil {
			return zero, err
		}
		byID[loaded.Records[i].Atom.ID] = loaded.Records[i]
	}
	records := make([]scopepolicy.Record, 0, len(visible))
	for _, id := range visible {
		records = append(records, byID[id])
	}
	result, err := retrieval.DeduplicateCandidateRecords(ctx, records)
	if err != nil {
		return zero, err
	}
	// readIDs has released its transaction/connection. Check real time and the
	// original epoch again after computation, still inside the authority fence.
	if err := a.current(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

// classifyCompatibility is deliberately private: no provider registration or
// public semantic mode is activated. The provider cannot extend the prepared
// candidate grant, and loading and classification share its original fence.
func (a *candidateDedupAccess) classifyCompatibility(parent context.Context, q domain.CandidateDedupQuery, provider retrieval.CandidateCompatibilityProvider) (_ retrieval.CandidateCompatibilityResult, retErr error) {
	zero := retrieval.CandidateCompatibilityResult{}
	defer func() {
		retErr = a.failure(parent, retErr)
		a.access.store.recordAuthorizationDenial(retErr)
	}()
	q, err := domain.NormalizeCandidateDedup(q)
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
	return retrieval.ClassifyCandidatePairs(ctx, loaded.Records, provider, a.current)
}

func (a *candidateDedupAccess) Publish(parent context.Context, sink func(context.Context) error) (retErr error) {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	defer func() {
		retErr = a.failure(parent, retErr)
		a.access.store.recordAuthorizationDenial(retErr)
	}()
	ctx, cancel := a.bounded(parent)
	defer cancel()
	a.access.store.authority.RLock()
	defer a.access.store.authority.RUnlock()
	if err := a.current(ctx); err != nil {
		return err
	}
	if err := sink(ctx); err != nil {
		return err
	}
	return a.current(ctx)
}

var _ retrieval.CandidateDedupReadAccess = (*candidateDedupAccess)(nil)
