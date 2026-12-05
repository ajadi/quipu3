package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type compositionNamespace uint8

const (
	compositionAtoms compositionNamespace = iota + 1
	compositionTemporal
	compositionPreparationTimeout = 30 * time.Second
)

// Records retain the original issued authority, separately from policy maps.
type compositionIssued struct {
	namespace compositionNamespace
	coreID    string
	epoch     int64
	issuedAt  time.Time
	expiresAt time.Time
}

type compositionPreparationFailure struct{ cause error }

// Preserve the caller's methods without comparing its concrete Context value.
// A caller may legitimately implement Context with an incomparable value type.
type compositionCallerContext struct{ context.Context }

func (e *compositionPreparationFailure) Error() string { return e.cause.Error() }
func (e *compositionPreparationFailure) Unwrap() error { return e.cause }

func compositionFenceFailure(err error) bool {
	var failure *compositionPreparationFailure
	return errors.As(err, &failure)
}

// The owner creates this budget before waiting for the authority lock. It is
// deliberately unrelated to leaseTransaction.check/arm and any commit hook.
type compositionPreparation struct {
	store             *Store
	parent            context.Context
	budget            context.Context
	ctx               context.Context
	cancels           []context.CancelFunc
	tx                *sql.Tx
	issued            []compositionIssued
	requestedOrigins  []*compositionRequestedOrigin
	probeOrigins      []*compositionProbeOrigin
	storedAuthorities []*compositionStoredAuthority
	verifiedRetries   []compositionVerifiedRetrySeal
	failure           error
	armed             bool
	closed            bool
}

func newCompositionPreparation(parent context.Context, s *Store) *compositionPreparation {
	original := &compositionCallerContext{parent}
	budget, cancel := context.WithTimeout(original, compositionPreparationTimeout)
	return &compositionPreparation{store: s, parent: original, budget: budget, ctx: budget, cancels: []context.CancelFunc{cancel}}
}

func (p *compositionPreparation) close() {
	p.closed = true
	for i := len(p.cancels) - 1; i >= 0; i-- {
		p.cancels[i]()
	}
}

func (p *compositionPreparation) refuse(err error) error {
	if p.failure == nil {
		p.failure = &compositionPreparationFailure{cause: err}
	}
	return p.failure
}

// Classify original clocks before consulting a derived context's timer.
func (p *compositionPreparation) originalClocks() error {
	if err := authorizationContextError(p.parent); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, d := range p.issued {
		if now.Before(d.issuedAt) || !now.Before(d.expiresAt) {
			return domain.Fail("policy_rejected", "authorization lease expired")
		}
	}
	return nil
}

func (p *compositionPreparation) clocks() error {
	if err := p.originalClocks(); err != nil {
		return err
	}
	if err := authorizationContextError(p.budget); err != nil {
		return err
	}
	return authorizationContextError(p.ctx)
}

func (p *compositionPreparation) register(namespace compositionNamespace, d scopepolicy.Decision) error {
	if p == nil {
		return nil
	}
	if p.failure != nil {
		return p.failure
	}
	// Retain the just-issued decision before classifying budget/derived timers.
	// Its original expiry must win even when such a timer has already fired.
	if err := p.originalClocks(); err != nil {
		return p.refuse(err)
	}
	if p.armed || p.closed {
		return p.refuse(domain.Fail("policy_unavailable", "composition preparation is no longer available"))
	}
	// No deduplication: each successful Resolve contributes its own clocks.
	p.issued = append(p.issued, compositionIssued{namespace, d.CoreID, d.Epoch, d.IssuedAt, d.ExpiresAt})
	if err := authorizationContextError(p.parent); err != nil {
		return p.refuse(err)
	}
	if p.store == nil || (namespace != compositionAtoms && namespace != compositionTemporal) || d.CoreID != p.store.identity || d.Epoch < 1 || d.IssuedAt.IsZero() || d.ExpiresAt.IsZero() || !d.IssuedAt.Before(d.ExpiresAt) {
		return p.refuse(domain.Fail("policy_rejected", "invalid composition authority"))
	}
	if err := p.clocks(); err != nil {
		return p.refuse(err)
	}
	if deadline, ok := p.ctx.Deadline(); !ok || d.ExpiresAt.Before(deadline) {
		child, cancel := context.WithDeadline(p.ctx, d.ExpiresAt)
		p.ctx = child
		p.cancels = append(p.cancels, cancel)
	}
	return p.checkUnarmed()
}

func (p *compositionPreparation) checkUnarmed() error {
	if p == nil {
		return nil
	}
	if p.failure != nil {
		return p.failure
	}
	if err := p.clocks(); err != nil {
		return p.refuse(err)
	}
	if p.armed || p.closed {
		return p.refuse(domain.Fail("policy_unavailable", "composition preparation is no longer available"))
	}
	if p.store == nil || p.tx == nil {
		return p.refuse(domain.Fail("policy_unavailable", "composition transaction is unavailable"))
	}
	if len(p.issued) == 0 {
		return nil
	}
	var epoch int64
	// This one raw authority query must never call the guarded helpers.
	err := p.tx.QueryRowContext(p.ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch)
	if clockErr := p.clocks(); clockErr != nil {
		return p.refuse(clockErr)
	}
	if err != nil {
		return p.refuse(domain.Fail("policy_unavailable", "authorization epoch is unavailable"))
	}
	for _, d := range p.issued {
		if d.coreID != p.store.identity || d.epoch != epoch {
			return p.refuse(domain.Fail("policy_rejected", "authorization changed; resolve again"))
		}
	}
	return nil
}

func (p *compositionPreparation) queryContext(ctx context.Context, q epochQuerier) (context.Context, error) {
	if p == nil {
		return ctx, nil
	}
	if err := p.checkUnarmed(); err != nil {
		return nil, err
	}
	if tx, ok := q.(*sql.Tx); !ok || tx != p.tx {
		return nil, p.refuse(domain.Fail("policy_unavailable", "composition transaction changed"))
	}
	return p.ctx, nil
}

type compositionRow struct {
	ctx   context.Context
	q     epochQuerier
	owner *compositionPreparation
	query string
	args  []any
}

func compositionQueryRow(ctx context.Context, q epochQuerier, p *compositionPreparation, query string, args ...any) scanner {
	if p == nil {
		return q.QueryRowContext(ctx, query, args...)
	}
	return &compositionRow{ctx, q, p, query, args}
}

func (r *compositionRow) Scan(dest ...any) error {
	ctx, err := r.owner.queryContext(r.ctx, r.q)
	if err != nil {
		return err
	}
	return compositionScan(r.q.QueryRowContext(ctx, r.query, r.args...), r.owner, dest...)
}

// SQL may return a value after its original authority has elapsed. Scan into
// operation-owned destinations, and publish only after the post-read fence.
func compositionScan(row scanner, p *compositionPreparation, dest ...any) error {
	if p == nil {
		return row.Scan(dest...)
	}
	buffer := make([]any, len(dest))
	for i, target := range dest {
		value := reflect.ValueOf(target)
		if value.Kind() != reflect.Pointer || value.IsNil() {
			if fenceErr := p.checkUnarmed(); fenceErr != nil {
				return fenceErr
			}
			return domain.Fail("storage_error", "invalid composition scan destination")
		}
		buffer[i] = reflect.New(value.Type().Elem()).Interface()
	}
	err := row.Scan(buffer...)
	if fenceErr := p.checkUnarmed(); fenceErr != nil {
		return fenceErr
	}
	if err == nil {
		for i, target := range dest {
			reflect.ValueOf(target).Elem().Set(reflect.ValueOf(buffer[i]).Elem())
		}
	}
	return err
}

type compositionRows struct {
	rows  *sql.Rows
	owner *compositionPreparation
}

func compositionQueryRows(ctx context.Context, tx *sql.Tx, p *compositionPreparation, query string, args ...any) (*compositionRows, error) {
	ctx, err := p.queryContext(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if fenceErr := p.checkUnarmed(); fenceErr != nil {
		if rows != nil {
			rows.Close()
		}
		return nil, fenceErr
	}
	if err != nil {
		return nil, err
	}
	return &compositionRows{rows, p}, nil
}

func (r *compositionRows) check() error {
	if err := r.owner.checkUnarmed(); err != nil {
		r.rows.Close()
		return err
	}
	return nil
}

func (r *compositionRows) Next() bool {
	if r.check() != nil {
		return false
	}
	next := r.rows.Next()
	if r.check() != nil {
		return false
	}
	return next
}

func (r *compositionRows) Scan(dest ...any) error {
	if err := r.check(); err != nil {
		return err
	}
	err := compositionScan(r.rows, r.owner, dest...)
	if compositionFenceFailure(err) {
		r.rows.Close()
	}
	return err
}

func (r *compositionRows) Err() error {
	if err := r.check(); err != nil {
		return err
	}
	err := r.rows.Err()
	if fenceErr := r.check(); fenceErr != nil {
		return fenceErr
	}
	return err
}

func (r *compositionRows) Close() error {
	before := r.owner.checkUnarmed()
	err := r.rows.Close() // cleanup remains mandatory after refusal
	if before != nil {
		return before
	}
	if fenceErr := r.owner.checkUnarmed(); fenceErr != nil {
		return fenceErr
	}
	return err
}
