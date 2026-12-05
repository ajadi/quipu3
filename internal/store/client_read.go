package store

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type clientReadAccess struct {
	inner         *authorizedAccess
	token         string
	project       string
	grantID       string
	grantRevision int64
	// deviceKind is the immutable client_grants.device_kind of the grant
	// validClientGrant authenticated ("" for an action grant).
	deviceKind string
}

var _ clientgrant.DeviceAccess = (*clientReadAccess)(nil)

// DeviceKind reports the client kind of the authenticated grant
// (clientgrant.DeviceAccess). It reads nothing.
func (a *clientReadAccess) DeviceKind() string {
	if a == nil {
		return ""
	}
	return a.deviceKind
}

// AuthorizeClientRead returns only project-witnessed get permissions. A normal
// owner/user scope grant may still authorize more, but this client grant cannot.
func (s *Store) AuthorizeClientRead(ctx context.Context, token, project string) (clientgrant.ReadAccess, error) {
	return s.AuthorizeClientOperation(ctx, token, project, "get")
}

// AuthorizeClientOperation narrows a live read grant to one project-only Core
// operation. It cannot authorize mutations or choose a request-supplied owner.
func (s *Store) AuthorizeClientOperation(ctx context.Context, token, project, operation string) (clientgrant.ReadAccess, error) {
	switch operation {
	case "get", "search", "graph_expand":
	default:
		return nil, domain.Fail("policy_rejected", "unsupported client read operation")
	}
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return nil, err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	g, err := s.validClientGrant(ctx, tx, token, project, "read", now)
	if err != nil {
		return nil, err
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	decision, err := snapshot.ResolveProjectOnly(g.Owner, &scopepolicy.Selector{CurrentProject: project, Consumer: "client"}, operation, now)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &clientReadAccess{inner: &authorizedAccess{store: s, decision: decision, snapshot: snapshot}, token: token, project: project, grantID: g.ID, grantRevision: g.Revision, deviceKind: g.DeviceKind}, nil
}

func (a *clientReadAccess) current(ctx context.Context) (time.Time, error) {
	if a == nil || a.inner == nil || a.inner.store == nil {
		return time.Time{}, domain.Fail("policy_rejected", "client read handle is invalid")
	}
	s := a.inner.store
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback()
	g, err := s.validClientGrant(ctx, tx, a.token, a.project, "read", time.Now().UTC())
	if err != nil {
		return time.Time{}, err
	}
	if g.ID != a.grantID || g.Revision != a.grantRevision {
		return time.Time{}, domain.Fail("policy_rejected", "client grant changed")
	}
	if err = a.inner.currentUsing(ctx, tx); err != nil {
		return time.Time{}, err
	}
	deadline := time.UnixMicro(g.Expires).UTC()
	if a.inner.decision.ExpiresAt.Before(deadline) {
		deadline = a.inner.decision.ExpiresAt
	}
	return deadline, tx.Commit()
}

func (a *clientReadAccess) Read(ctx context.Context, query scopepolicy.Query) (scopepolicy.Result, error) {
	zero := scopepolicy.Result{Records: []scopepolicy.Record{}}
	if a == nil || a.inner == nil {
		return zero, domain.Fail("policy_rejected", "client read handle is invalid")
	}
	s := a.inner.store
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	_, err := a.current(ctx)
	s.authority.RUnlock()
	if err != nil {
		return zero, err
	}
	result, err := a.inner.Read(ctx, query)
	if err != nil {
		return zero, err
	}
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	_, err = a.current(ctx)
	s.authority.RUnlock()
	if err != nil {
		return zero, err
	}
	return result, nil
}

// PublishBefore fences revocation and policy mutation through the sink. The
// sink must commit delivery atomically before deadline and return synchronously.
func (a *clientReadAccess) PublishBefore(ctx context.Context, sink func(time.Time) error) error {
	if a == nil || a.inner == nil || sink == nil {
		return domain.Invalid("client publication requires a handle and sink")
	}
	s := a.inner.store
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	deadline, err := a.current(ctx)
	if err != nil {
		return err
	}
	if !time.Now().UTC().Before(deadline) {
		return domain.Fail("policy_rejected", "client publication deadline expired")
	}
	if err = a.inner.publishSoloAtomSupport(ctx, func() error { return sink(deadline) }); err != nil {
		return err
	}
	if !time.Now().UTC().Before(deadline) {
		return domain.Fail("policy_rejected", "client publication missed deadline")
	}
	return ctx.Err()
}
