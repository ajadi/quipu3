package store

import (
	"context"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"slices"
	"strings"
	"time"
)

// Private deterministic test support; it runs before the publication fence.
var contextPreparationReadSeam func()

// DeliverContextPreparation combines authorized Memory and declared State at
// publication. It deliberately provides no packet sufficiency or planning claim.
func (s *Store) DeliverContextPreparation(parent context.Context, principal string, request contextpolicy.Request, sink func(contextpolicy.Preparation) error) (retErr error) {
	if err := request.Validate(); err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("publication sink is required")
	}
	selector := *request.Selector
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	request.Selector = &selector
	request.Query.Tags = slices.Clone(request.Query.Tags)
	request.Query.Vector = slices.Clone(request.Query.Vector)
	if request.Query.Generation != nil {
		generation := *request.Query.Generation
		request.Query.Generation = &generation
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	workContext := ctx
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, workContext, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	issued, err := s.Authorize(ctx, principal, &selector, "search")
	if err != nil {
		return err
	}
	access := issued.(*authorizedAccess)
	memory, err := access.Read(ctx, request.Query)
	if err != nil {
		return err
	}
	if contextPreparationReadSeam != nil {
		contextPreparationReadSeam()
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	now := time.Now().UTC()
	state, err := stateAccess(ctx, tx, s, principal, selector.CurrentProject, "get", now)
	if err != nil {
		return err
	}
	if state == nil {
		return domain.Fail("policy_rejected", "context State requires a project read grant")
	}
	expiry = access.decision.ExpiresAt
	if state.decision.ExpiresAt.Before(expiry) {
		expiry = state.decision.ExpiresAt
	}
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = state.currentUsing(ctx, tx); err != nil {
		return err
	}
	result := contextpolicy.Preparation{Version: contextpolicy.Version, Purpose: request.Purpose, Selector: selector, AsOf: now, Memory: memory, Assembly: "not_assembled"}
	result.StateSequence, _, err = stateCheckpoint(ctx, tx)
	if err != nil {
		return err
	}
	project, err := readStateView(ctx, tx, selector.CurrentProject, "project", strings.TrimPrefix(selector.CurrentProject, "project:"), 0, now, transaction.check)
	if err != nil {
		return err
	}
	result.States = append(result.States, project)
	if selector.TaskID != "" {
		task, err := readStateView(ctx, tx, selector.CurrentProject, "task", selector.TaskID, 0, now, transaction.check)
		if err != nil {
			return err
		}
		result.States = append(result.States, task)
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = state.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(result); err != nil {
		return err
	}
	if err = transaction.close(); err != nil {
		return err
	}
	return transaction.check()
}
