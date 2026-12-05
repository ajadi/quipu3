package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/mattn/go-sqlite3"
)

// A single dispatcher belongs to each actual connection. The pinned driver
// retains registered callback handles until connection close, so registering
// a closure over a request on every transaction would leak those requests.
type leaseCommitSlot struct {
	connection    *sqlite3.SQLiteConn
	active        atomic.Pointer[leaseTransaction]
	trustedRead   atomic.Bool // set only after actual query_only + private BEGIN
	basisRequired atomic.Bool
	basis         atomic.Pointer[erasureBasisDriverCommitGate]
}

func (slot *leaseCommitSlot) admit() int {
	if guard := slot.active.Load(); guard != nil {
		if err := guard.check(); err != nil {
			guard.rejected = err
			return 1
		}
	}
	if slot.basisRequired.Load() && !slot.trustedRead.Load() {
		if gate := slot.basis.Load(); gate == nil || gate.admit() != 0 {
			return 1
		}
	}
	return 0
}

type leaseTransaction struct {
	store        *Store
	conn         *sql.Conn
	tx           *sql.Tx
	parent       context.Context
	ctx          context.Context
	cancel       context.CancelFunc
	expires      time.Time
	slot         *leaseCommitSlot
	rejected     error // callback and Commit run synchronously on the reserved connection
	closed       bool
	committed    bool // physical COMMIT succeeded; acknowledgement may still be withheld
	basis        *erasureBasisPublication
	basisFailure error
	// Only an integrity operation's unit lease carries its read cutoff.
	sanitationCutoff *soloSanitationReadCutoff
	// operation is set only on an integrity operation's unit lease. Its
	// connection belongs to the operation: close ends the current unit
	// transaction, and expiry uses the operation's effective clock.
	operation *soloIntegrityOperation
	// clock, when set, is the effective clock of the operation this lease
	// serves on another connection (the final unit's job writer).
	clock *soloIntegrityClock
	// unitCancellation keeps the same Done channel when an operation's
	// additional source decisions narrow its deadline.
	unitCancellation *soloIntegrityCancellation
}

func (g *leaseTransaction) operationClock() *soloIntegrityClock {
	if g.operation != nil {
		return g.operation.clock
	}
	return g.clock
}

// deadlineContext retains ordinary leases' wall-clock behavior. Operation
// publications use the effective lifetime while keeping the real caller parent.
func (g *leaseTransaction) deadlineContext(parent context.Context) (context.Context, context.CancelFunc) {
	if clock := g.operationClock(); clock != nil {
		return context.WithTimeout(parent, clock.until(g.expires))
	}
	return context.WithDeadline(parent, g.expires)
}

// now is the instant compared with the issued lease expiry.
func (g *leaseTransaction) now() time.Time {
	if g.operation != nil {
		return g.operation.clock.now()
	}
	if g.clock != nil {
		return g.clock.now()
	}
	return time.Now()
}

func (s *Store) beginLeaseTransaction(ctx context.Context) (*leaseTransaction, error) {
	return s.beginLeaseTransactionOptions(ctx, nil)
}

func (s *Store) beginLeaseReadTransaction(ctx context.Context) (*leaseTransaction, error) {
	return s.beginLeaseTransactionOptions(context.WithValue(ctx, leaseReadKey{}, true), &sql.TxOptions{ReadOnly: true})
}

func (s *Store) beginLeaseTransactionOptions(ctx context.Context, options *sql.TxOptions) (*leaseTransaction, error) {
	if err := leaseParentError(ctx); err != nil {
		return nil, err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	// Refuse unsupported connections before executing BEGIN or protected SQL.
	err = conn.Raw(func(raw any) error {
		if _, ok := raw.(*leaseSQLiteConn); !ok {
			return domain.Fail("storage_error", "commit authorization requires the Store SQLite adapter")
		}
		return nil
	})
	if err != nil {
		return nil, leaseCleanupError(err, conn.Close())
	}
	// The real driver BEGIN still receives ctx. Only database/sql's automatic
	// rollback lifetime is detached; all protected work keeps the caller context.
	tx, err := conn.BeginTx(leaseLifetimeContext(ctx), options)
	if err != nil {
		if parentErr := leaseParentError(ctx); parentErr != nil {
			err = parentErr
		}
		return nil, leaseCleanupError(err, closeLeaseConnection(conn, nil))
	}
	g := &leaseTransaction{store: s, conn: conn, tx: tx, parent: ctx}
	if err := leaseParentError(ctx); err != nil {
		return nil, leaseCleanupError(err, g.close())
	}
	return g, nil
}

func leaseCleanupError(operationErr, cleanupErr error) error {
	if cleanupErr == nil {
		return operationErr
	}
	return errors.Join(operationErr, cleanupErr)
}

func leaseParentError(parent context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if deadline, ok := parent.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// arm binds the complete issued decision, never a caller-supplied expiry.
// The caller holds authority and this connection until close. No SQL or store
// operation runs inside the commit callback itself.
func (g *leaseTransaction) arm(expires time.Time) (context.Context, error) {
	if g.closed || g.ctx != nil || expires.IsZero() {
		return nil, domain.Fail("policy_rejected", "invalid commit authorization")
	}
	g.expires = expires
	if clock := g.operationClock(); clock != nil {
		if g.unitCancellation == nil {
			g.unitCancellation = newSoloIntegrityCancellation(g.parent, clock, expires)
			g.cancel = g.unitCancellation.close
		} else {
			g.unitCancellation.narrow(expires)
		}
		g.ctx = g.unitCancellation.ctx
	} else {
		g.ctx, g.cancel = context.WithDeadline(g.parent, expires)
	}
	if err := g.check(); err != nil {
		return nil, err
	}
	err := g.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return domain.Fail("storage_error", "commit authorization requires the pinned SQLite driver")
		}
		slot := &adapter.commitLease
		if !slot.active.CompareAndSwap(nil, g) {
			return domain.Fail("storage_error", "commit authorization is already active")
		}
		g.slot = slot
		return nil
	})
	if err != nil {
		return nil, err
	}
	return g.ctx, nil
}

// narrowExpiry incorporates an additional issued source decision into an armed
// transaction. It cannot extend authority. The physical commit hook and every
// acknowledgement use this earlier boundary. Operation contexts also shorten
// their effective timer without replacing or canceling the work context.
func (g *leaseTransaction) narrowExpiry(expires time.Time) error {
	if g.closed || g.ctx == nil || expires.IsZero() {
		return domain.Fail("policy_rejected", "invalid additional commit authorization")
	}
	if expires.Before(g.expires) {
		g.expires = expires
		if g.unitCancellation != nil {
			g.unitCancellation.narrow(expires)
		}
	}
	return g.check()
}

func (g *leaseTransaction) check() error {
	if err := leaseParentError(g.parent); err != nil {
		return err
	}
	// Timer delivery can lag the actual earlier caller deadline. Check that
	// deadline at physical admission and acknowledgement, including after
	// cleanup has canceled only our work context.
	if g.ctx == nil || !g.now().Before(g.expires) || g.unitCancellation != nil && g.unitCancellation.expired() {
		expired := domain.Fail("policy_rejected", "authorization lease expired before commit acknowledgement")
		if g.ctx != nil && (g.operation != nil || g.clock != nil && !g.committed) && (g.unitCancellation == nil || g.unitCancellation.canRetry()) {
			// An operation unit lapses; the operation redoes it under fresh
			// decisions or refuses if the authority itself has ended. The
			// separate final writer is retryable only before physical COMMIT;
			// after that, acknowledgement expiry must remain definitive.
			return &soloIntegrityLapseError{expired: expired}
		}
		return expired
	}
	if g.closed {
		return nil // cleanup cancels the work context, not the caller or issued lease
	}
	return soloIntegrityContextError(g.ctx)
}

func (g *leaseTransaction) contextError(err error) error {
	if g.unitCancellation != nil {
		return soloIntegrityWorkError(g.ctx, err)
	}
	if err == nil {
		return nil
	}
	if current := g.check(); current != nil {
		return current
	}
	return err
}

func (g *leaseTransaction) commit() error {
	if g.closed {
		return sql.ErrTxDone
	}
	if err := g.check(); err != nil {
		return err
	}
	if err := g.validateBasisCommit(); err != nil {
		return err
	}
	err := g.tx.Commit()
	if err == nil {
		g.committed = true
		if g.unitCancellation != nil && (g.operation == nil || g.operation.writer == g) {
			g.unitCancellation.committed()
		}
	}
	if g.rejected != nil {
		return g.rejected
	}
	if err != nil {
		return g.contextError(err)
	}
	// Admission occurred inside SQLite. A later cancellation/expiry withholds
	// acknowledgement; callers must recover by an authorized exact retry.
	return g.check()
}

func (g *leaseTransaction) close() error {
	if g.operation != nil {
		return g.operation.endUnitTransaction(g)
	}
	if g.closed {
		return nil
	}
	g.closed = true
	if g.basis != nil && !g.basis.detached {
		_ = g.basis.detachBeforeCompletion()
	}
	rollbackErr := g.tx.Rollback()
	if errors.Is(rollbackErr, sql.ErrTxDone) {
		rollbackErr = nil
	}
	rollbackErr = errors.Join(rollbackErr, g.releaseBasisAfterRollback())
	if g.slot != nil {
		g.slot.active.CompareAndSwap(g, nil)
	}
	if g.cancel != nil {
		g.cancel()
	}
	return closeLeaseConnection(g.conn, rollbackErr)
}

func closeLeaseConnection(conn *sql.Conn, rollbackErr error) error {
	// database/sql considers a failed COMMIT complete even if the driver's
	// best-effort ROLLBACK failed. Never return a still-open transaction to the
	// pool; closing the physical connection supplies SQLite's final rollback.
	inspectErr := conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			rollbackErr = domain.Fail("storage_error", "cannot verify commit cleanup")
			return driver.ErrBadConn
		}
		if rollbackErr != nil || !adapter.AutoCommit() || adapter.queryOnlyUncertain {
			if rollbackErr == nil {
				rollbackErr = domain.Fail("storage_error", "commit cleanup left an open transaction or uncertain read-only mode")
			}
			return driver.ErrBadConn
		}
		return nil
	})
	if errors.Is(inspectErr, driver.ErrBadConn) || errors.Is(inspectErr, sql.ErrConnDone) {
		inspectErr = nil // Raw discarded it, or the driver already discarded it.
	}
	closeErr := conn.Close()
	if errors.Is(closeErr, sql.ErrConnDone) {
		closeErr = nil
	}
	return errors.Join(rollbackErr, inspectErr, closeErr)
}
