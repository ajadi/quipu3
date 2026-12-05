package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
)

// DeliverWorkingContext rebuilds a saved recipe under current read authority.
// The reserved transaction remains open through synchronous publication; a
// resume never changes the recipe, head, command ledger or dependency ledger.
func (s *Store) DeliverWorkingContext(parent context.Context, principal string, request retrieval.WorkingContextResume, sink func(context.Context, []byte) error) (retErr error) {
	return s.deliverWorkingContext(parent, principal, "", "", request, sink)
}

func (s *Store) deliverWorkingContext(parent context.Context, principal, token, project string, request retrieval.WorkingContextResume, sink func(context.Context, []byte) error) (retErr error) {
	request, err := retrieval.NormalizeWorkingContextResume(request)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("working context publication sink is required")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { retErr = leaseCleanupError(retErr, tx.close()) }()
	var grant clientGrant
	if project != "" {
		grant, err = s.validClientGrant(ctx, tx.tx, token, project, "read", time.Now().UTC())
		if err != nil {
			return err
		}
		principal = grant.Owner
		ctx = context.WithValue(ctx, clientProjectReadKey{}, project)
		a.ctx = ctx
	}
	selector := request.Entry.AuthoritySelector()
	snapshot, issued, err := s.selectedReadAuthority(ctx, tx.tx, principal, &selector)
	if err != nil {
		return err
	}
	if err = a.merge(tx.tx, issued); err != nil {
		return err
	}
	if project != "" {
		if err = a.merge(tx.tx, knowledgeAccess{expires: time.UnixMicro(grant.Expires).UTC()}); err != nil {
			return err
		}
	}
	work := a.ctx
	if err = invalidationAccessCurrent(work, tx.tx, a.access); err != nil {
		return err
	}
	if err = erasureRestoreAvailable(work, tx.tx); err != nil {
		return err
	}
	if err = erasureIdentityAvailable(work, tx.tx, "working_context", request.ContextID); err != nil {
		return err
	}
	members := append([]string{selector.CurrentProject}, selector.RelatedScopes...)
	slices.Sort(members)
	members = slices.Compact(members)
	encodedMembers, err := json.Marshal(members)
	if err != nil {
		return err
	}
	var storedMembers, history string
	var head int64
	err = tx.tx.QueryRowContext(work, `SELECT memberships,head_revision,history_sha256 FROM working_context_records WHERE context_id=?`, request.ContextID).Scan(&storedMembers, &head, &history)
	if errors.Is(err, sql.ErrNoRows) {
		return knowledgeNotFound()
	}
	if err != nil {
		return err
	}
	if storedMembers != string(encodedMembers) || head < 1 || head > 1024 || !validSHA256(history) {
		return knowledgeNotFound()
	}
	// Only hydrate the bounded recipe after exact selected membership admission.
	if err = requireSoloStoredSupport(work, tx.tx, "working_context", request.ContextID, head); err != nil {
		return err
	}
	var raw, payloadHash string
	err = tx.tx.QueryRowContext(work, `SELECT payload,payload_sha256 FROM working_context_versions WHERE context_id=? AND revision=?`, request.ContextID, head).Scan(&raw, &payloadHash)
	if errors.Is(err, sql.ErrNoRows) {
		return knowledgeNotFound()
	}
	if err != nil {
		return err
	}
	if knowledgeHash([]byte(raw)) != payloadHash {
		return knowledgeNotFound()
	}
	recipe, err := workingContextDecodeRecipe(raw)
	if err != nil {
		return err
	}
	if recipe.Entry.Project != selector.CurrentProject || recipe.Profile.TaskID != request.Entry.Selector.TaskID || !slices.Equal(recipe.Entry.RelatedScopes, selector.RelatedScopes) {
		return knowledgeNotFound()
	}
	prepared := workingContextPrepared{recipe: recipe, snapshot: snapshot, members: members}
	if err = s.workingContextReplayAuthority(&a, tx, principal, prepared, request.ContextID, head); err != nil {
		return err
	}
	// Session and budget affect this delivery, not durable identity or binding.
	prepared.recipe.Entry.SessionID = request.Entry.Selector.SessionID
	prepared, err = s.assembleWorkingContext(&a, tx, principal, prepared)
	if err != nil {
		return err
	}
	binding, err := retrieval.BindWorkingContextRevision(request.Entry, recipe.Profile, head, prepared.snapshot.Epoch, prepared.assembly.packet.Checkpoint, prepared.dependencies)
	if err != nil {
		return err
	}
	if !request.Refresh {
		if err = retrieval.RequireWorkingContextRevision(binding, request.ExpectedToken); err != nil {
			return err
		}
	}
	work, err = tx.arm(a.access.expires)
	if err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	packet := prepared.assembly.packet
	packet.Version, packet.WorkingContext = retrieval.WorkingContextPacketVersion, &binding
	for i, hydrate := range prepared.assembly.hydrations {
		if hydrate != nil {
			if err = hydrate(work, &packet.Items[i]); err != nil {
				return err
			}
		}
	}
	encoded, err := retrieval.FitContextPacket(request.Entry, packet)
	if err != nil {
		return err
	}
	if err = workingContextFault("before_resume_publish"); err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	for _, metadata := range prepared.assembly.metadata {
		if err = knowledgeRecheckHeads(work, tx.tx, metadata); err != nil {
			return err
		}
	}
	if err = erasureIdentityAvailable(work, tx.tx, "working_context", request.ContextID); err != nil {
		return err
	}
	if err = requireSoloStoredSupport(work, tx.tx, "working_context", request.ContextID, head); err != nil {
		return err
	}
	if err = tx.check(); err != nil {
		return err
	}
	if project != "" {
		current, err := s.validClientGrant(work, tx.tx, token, project, "read", time.Now().UTC())
		if err != nil {
			return err
		}
		if current.ID != grant.ID || current.Revision != grant.Revision {
			return domain.Fail("policy_rejected", "client grant changed")
		}
	}
	if err = sink(work, encoded); err != nil {
		return tx.contextError(err)
	}
	if err = requireSoloStoredSupport(work, tx.tx, "working_context", request.ContextID, head); err != nil {
		return err
	}
	if project != "" {
		if _, err = s.validClientGrant(work, tx.tx, token, project, "read", time.Now().UTC()); err != nil {
			return err
		}
	}
	return a.access.current(work, tx.tx, tx)
}
