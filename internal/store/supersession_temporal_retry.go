package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This private owner grants no authority and verifies no stored command. Its
// caller must first complete requested/stored authority and canonical integrity
// validation on the same preparation while holding the authority mutation lock.
// It retains only the scalar result and the original unarmed operation clocks.
type compositionRetryAcknowledgement struct {
	preparation *compositionPreparation
	guard       *leaseTransaction
	store       *Store
	conn        *sql.Conn
	tx          *sql.Tx
	parent      *compositionCallerContext
	budget      context.Context
	preparedCtx context.Context
	coreID      string
	issued      []compositionIssued
	retained    domain.SupersessionTemporalReceipt
	started     bool
	cleaned     bool
}

func newCompositionRetryAcknowledgement(p *compositionPreparation, g *leaseTransaction, retained domain.SupersessionTemporalReceipt) (*compositionRetryAcknowledgement, error) {
	if p == nil {
		return nil, domain.Fail("policy_unavailable", "composition preparation is unavailable")
	}
	if p.failure != nil {
		return nil, p.failure
	}
	if err := p.clocks(); err != nil {
		return nil, p.refuse(err)
	}
	parent, ok := p.parent.(*compositionCallerContext)
	if !ok || parent == nil {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition original caller changed"))
	}
	if g == nil || p.store == nil || p.tx == nil || g.conn == nil || g.store != p.store || g.tx != p.tx || g.parent != p.budget || g.closed || g.ctx != nil || g.slot != nil || g.cancel != nil || p.armed || p.closed {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition retry transaction changed"))
	}
	var atoms, temporal bool
	for _, d := range p.issued {
		atoms = atoms || d.namespace == compositionAtoms
		temporal = temporal || d.namespace == compositionTemporal
	}
	if !atoms || !temporal {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition authority is incomplete"))
	}
	if err := p.checkUnarmed(); err != nil {
		return nil, err
	}
	r := &compositionRetryAcknowledgement{preparation: p, guard: g, store: p.store,
		conn: g.conn, tx: p.tx, parent: parent, budget: p.budget, preparedCtx: p.ctx,
		coreID: p.store.identity, issued: append([]compositionIssued(nil), p.issued...), retained: retained}
	return r, nil
}

// This fence also runs after physical rollback/cleanup. It executes no SQL,
// invokes no unarmed or armed transaction check, and renews no issued authority.
func (r *compositionRetryAcknowledgement) clocks() error {
	if r == nil || r.preparation == nil {
		return domain.Fail("policy_unavailable", "composition retry is unavailable")
	}
	p := r.preparation
	if p.failure != nil {
		return p.failure
	}
	if err := authorizationContextError(r.parent); err != nil {
		return p.refuse(err)
	}
	now := time.Now().UTC()
	for _, d := range r.issued {
		if now.Before(d.issuedAt) || !now.Before(d.expiresAt) {
			return p.refuse(domain.Fail("policy_rejected", "authorization lease expired"))
		}
	}
	if err := authorizationContextError(r.budget); err != nil {
		return p.refuse(err)
	}
	if err := authorizationContextError(r.preparedCtx); err != nil {
		return p.refuse(err)
	}
	parent, ok := p.parent.(*compositionCallerContext)
	if !ok || parent != r.parent || p.closed || p.armed || r.guard == nil || r.store != p.store || r.store != r.guard.store || r.conn != r.guard.conn || r.tx != p.tx || r.tx != r.guard.tx || r.budget != p.budget || r.preparedCtx != p.ctx || r.guard.parent != r.budget || r.guard.ctx != nil || r.guard.slot != nil || r.guard.cancel != nil || r.guard.closed != r.cleaned || len(r.issued) != len(p.issued) {
		return p.refuse(domain.Fail("policy_unavailable", "composition retry owner changed"))
	}
	if r.coreID != r.store.identity {
		return p.refuse(domain.Fail("policy_rejected", "composition Core identity changed"))
	}
	for i, d := range r.issued {
		if d != p.issued[i] {
			return p.refuse(domain.Fail("policy_unavailable", "composition original authority changed"))
		}
	}
	return nil
}

func (r *compositionRetryAcknowledgement) finish(admit scopepolicy.Admission) (domain.SupersessionTemporalReceipt, error) {
	var zero domain.SupersessionTemporalReceipt
	if err := r.clocks(); err != nil {
		return zero, err
	}
	p := r.preparation
	if r.started {
		return zero, p.refuse(domain.Fail("policy_unavailable", "composition retry acknowledgement already attempted"))
	}
	r.started = true
	if err := p.checkUnarmed(); err != nil {
		return zero, err
	}
	if err := r.clocks(); err != nil {
		return zero, err
	}
	outgoing := r.retained
	outgoing.Supersession.Duplicate = true
	admissionErr := admitAuthorization(r.preparedCtx, admit, outgoing)
	if err := r.clocks(); err != nil {
		return zero, err
	}
	if admissionErr != nil {
		return zero, p.refuse(admissionErr)
	}
	// The final epoch read must occur while the owned transaction is still live.
	if err := p.checkUnarmed(); err != nil {
		return zero, err
	}
	if err := r.clocks(); err != nil {
		return zero, err
	}
	cleanupErr := r.guard.close()
	r.cleaned = true
	if err := r.clocks(); err != nil {
		return zero, err
	}
	if cleanupErr != nil {
		return zero, p.refuse(cleanupErr)
	}
	return outgoing, nil
}
