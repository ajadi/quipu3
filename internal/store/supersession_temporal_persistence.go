package store

import (
	"context"
	"database/sql"
	"math"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// This owner accounts only for the reviewed epoch increments of its own SQL.
// Original decisions remain immutable; preparation helpers cannot be reused.
type compositionPersistence struct {
	preparation *compositionPreparation
	guard       *leaseTransaction
	store       *Store
	tx          *sql.Tx
	parent      context.Context
	budget      context.Context
	preparedCtx context.Context
	ctx         context.Context
	issued      []compositionIssued
	expected    int64
}

func newCompositionPersistence(p *compositionPreparation, g *leaseTransaction) (*compositionPersistence, error) {
	if p == nil {
		return nil, domain.Fail("policy_unavailable", "composition preparation is unavailable")
	}
	if p.failure != nil {
		return nil, p.failure
	}
	if err := p.clocks(); err != nil {
		return nil, p.refuse(err)
	}
	if g == nil || p.store == nil || p.tx == nil || g.store != p.store || g.tx != p.tx || g.parent != p.budget || g.closed || g.ctx != nil || p.armed || p.closed {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition transaction changed"))
	}
	if err := p.checkUnarmed(); err != nil {
		return nil, err
	}
	var atoms, temporal bool
	var expires time.Time
	for _, d := range p.issued {
		atoms = atoms || d.namespace == compositionAtoms
		temporal = temporal || d.namespace == compositionTemporal
		if expires.IsZero() || d.expiresAt.Before(expires) {
			expires = d.expiresAt
		}
	}
	if !atoms || !temporal {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition authority is incomplete"))
	}
	w := &compositionPersistence{preparation: p, guard: g, store: p.store, tx: p.tx,
		parent: p.parent, budget: p.budget, preparedCtx: p.ctx,
		issued: append([]compositionIssued(nil), p.issued...), expected: p.issued[0].epoch}
	// A failed arm must not permit registration, another arm or unarmed reads.
	p.armed = true
	ctx, err := g.arm(expires)
	if err != nil {
		if clockErr := p.clocks(); clockErr != nil {
			return nil, p.refuse(clockErr)
		}
		return nil, p.refuse(err)
	}
	w.ctx = ctx
	if err := w.fence(w.expected); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *compositionPersistence) refuse(err error) error {
	return w.preparation.refuse(err)
}

// This is also the clock-only ACK fence after COMMIT and physical cleanup.
// The preparation is kept live until ACK; no finished-transaction SQL occurs.
func (w *compositionPersistence) clocks() error {
	if w.preparation.failure != nil {
		return w.preparation.failure
	}
	if err := authorizationContextError(w.parent); err != nil {
		return w.refuse(err)
	}
	now := time.Now().UTC()
	for _, d := range w.issued {
		if now.Before(d.issuedAt) || !now.Before(d.expiresAt) {
			return w.refuse(domain.Fail("policy_rejected", "authorization lease expired"))
		}
	}
	if err := authorizationContextError(w.budget); err != nil {
		return w.refuse(err)
	}
	if err := authorizationContextError(w.preparedCtx); err != nil {
		return w.refuse(err)
	}
	if w.preparation.closed || !w.preparation.armed || w.store != w.preparation.store || w.store != w.guard.store || w.tx != w.preparation.tx || w.tx != w.guard.tx || w.guard.parent != w.budget {
		return w.refuse(domain.Fail("policy_unavailable", "composition transaction changed"))
	}
	for _, d := range w.issued {
		if d.coreID != w.store.identity {
			return w.refuse(domain.Fail("policy_rejected", "composition Core identity changed"))
		}
	}
	if err := w.guard.check(); err != nil {
		return w.refuse(err)
	}
	return nil
}

func (w *compositionPersistence) fence(expected int64) error {
	if err := w.clocks(); err != nil {
		return err
	}
	if w.guard.closed {
		return w.refuse(domain.Fail("policy_unavailable", "composition transaction is closed"))
	}
	var epoch int64
	err := w.tx.QueryRowContext(w.ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch)
	if clockErr := w.clocks(); clockErr != nil {
		return clockErr
	}
	if err != nil {
		return w.refuse(domain.Fail("policy_unavailable", "authorization epoch is unavailable"))
	}
	if epoch != expected {
		return w.refuse(domain.Fail("policy_rejected", "authorization changed during composition"))
	}
	return nil
}

func (w *compositionPersistence) sqlContext(ctx context.Context, tx *sql.Tx) (context.Context, error) {
	if err := w.fence(w.expected); err != nil {
		return nil, err
	}
	if tx != w.tx || ctx != w.ctx {
		return nil, w.refuse(domain.Fail("policy_unavailable", "composition SQL context changed"))
	}
	return w.ctx, nil
}

// delta and exactlyOne are fixed at reviewed call sites, never inferred from
// an observed epoch. Nil preserves the ordinary SQL and its result handling.
func compositionExec(ctx context.Context, tx *sql.Tx, w *compositionPersistence, delta int64, exactlyOne bool, query string, args ...any) (sql.Result, error) {
	if w == nil {
		return tx.ExecContext(ctx, query, args...)
	}
	ctx, err := w.sqlContext(ctx, tx)
	if err != nil {
		return nil, err
	}
	if delta < 0 || delta > 1 || delta == 1 && w.expected == math.MaxInt64 {
		return nil, w.refuse(domain.Fail("policy_unavailable", "invalid composition epoch increment"))
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if clockErr := w.clocks(); clockErr != nil {
		return nil, clockErr
	}
	if err != nil {
		return nil, w.refuse(err)
	}
	if delta == 1 || exactlyOne {
		n, rowErr := result.RowsAffected()
		if rowErr != nil {
			return nil, w.refuse(rowErr)
		}
		if n != 1 {
			return nil, w.refuse(domain.Fail("conflict", "composition row changed"))
		}
	}
	next := w.expected + delta
	if err := w.fence(next); err != nil {
		return nil, err
	}
	w.expected = next
	return result, nil
}

type compositionPersistenceRow struct {
	ctx   context.Context
	tx    *sql.Tx
	owner *compositionPersistence
	query string
	args  []any
}

func compositionPersistenceQueryRow(ctx context.Context, tx *sql.Tx, w *compositionPersistence, query string, args ...any) scanner {
	if w == nil {
		return tx.QueryRowContext(ctx, query, args...)
	}
	return &compositionPersistenceRow{ctx, tx, w, query, args}
}

func (r *compositionPersistenceRow) Scan(dest ...any) error {
	ctx, err := r.owner.sqlContext(r.ctx, r.tx)
	if err != nil {
		return err
	}
	buffer := make([]any, len(dest))
	for i, target := range dest {
		value := reflect.ValueOf(target)
		if value.Kind() != reflect.Pointer || value.IsNil() {
			return r.owner.refuse(domain.Fail("storage_error", "invalid composition scan destination"))
		}
		buffer[i] = reflect.New(value.Type().Elem()).Interface()
	}
	err = r.tx.QueryRowContext(ctx, r.query, r.args...).Scan(buffer...)
	if clockErr := r.owner.clocks(); clockErr != nil {
		return clockErr
	}
	if err != nil {
		return r.owner.refuse(err)
	}
	if err := r.owner.fence(r.owner.expected); err != nil {
		return err
	}
	for i, target := range dest {
		reflect.ValueOf(target).Elem().Set(reflect.ValueOf(buffer[i]).Elem())
	}
	return nil
}
