package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
)

// attachBasisPublication is an explicit private writer capability, not catalog
// enrollment. The caller must establish the complete enrolled source cut and
// attach before its first native DML. Existing legacy callers never attach.
func (g *leaseTransaction) attachBasisPublication(maxRows, maxKeyBytes int) (err error) {
	if g == nil {
		return errErasureBasisPublication
	}
	defer func() {
		if err != nil {
			g.basisFailure = err
		}
	}()
	if g.closed || g.committed || g.basis != nil || g.basisFailure != nil {
		return errErasureBasisPublication
	}
	if err = leaseParentError(g.parent); err != nil {
		return err
	}
	return g.conn.Raw(func(raw any) error {
		connection, ok := raw.(*leaseSQLiteConn)
		if !ok || connection.queryOnlyUncertain {
			return errErasureBasisPublication
		}
		g.basis, err = attachErasureBasisPublication(g.parent, connection.SQLiteConn, &connection.basisMutations, maxRows, maxKeyBytes)
		return err
	})
}

// publishBasis extends the caller's admission over the final catalog candidate.
// The callback sees the same caller-owned TX; it must perform no native writes.
func (g *leaseTransaction) publishBasis(admit func(context.Context, *sql.Tx, erasureBasisPublicationCost) error) error {
	if g == nil {
		return errErasureBasisPublication
	}
	if g.basisFailure != nil {
		return g.basisFailure
	}
	if g.basis == nil {
		g.basisFailure = errErasureBasisPublication
		return g.basisFailure
	}
	if admit == nil {
		g.basisFailure = errErasureBasisPublication
		return g.basisFailure
	}
	if err := g.check(); err != nil {
		g.basisFailure = err
		return err
	}
	g.basis.ctx = g.ctx
	err := g.basis.publishUsing(func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
		if err := g.check(); err != nil {
			return err
		}
		return admit(ctx, g.tx, cost)
	})
	if err != nil {
		g.basisFailure = err
	}
	return err
}

func (g *leaseTransaction) validateBasisCommit() error {
	if g.basisFailure != nil {
		return g.basisFailure
	}
	if g.basis == nil {
		return nil
	}
	if err := g.basis.validateBeforeCompletion(); err != nil {
		g.basisFailure = err
		return err
	}
	if err := g.basis.detachBeforeCompletion(); err != nil {
		g.basisFailure = err
		return err
	}
	return nil
}

// Called after owner Rollback (also after completed Commit). An unresolved
// native transaction is physically discarded before releasing its observer.
// Do not call observer.Close on a discarded SQLite pointer: AutoCommit would
// dereference a closed native handle.
func (g *leaseTransaction) releaseBasisAfterRollback() error {
	if g.basis == nil {
		return nil
	}
	discarded := false
	err := g.conn.Raw(func(raw any) error {
		connection, ok := raw.(*leaseSQLiteConn)
		if !ok || !connection.AutoCommit() || connection.queryOnlyUncertain {
			discarded = true
			return driver.ErrBadConn
		}
		return g.basis.releaseAfterCompletion()
	})
	if discarded || errors.Is(err, sql.ErrConnDone) || errors.Is(err, driver.ErrBadConn) {
		// Raw has closed/discarded this physical connection, or database/sql already
		// did so. Release only Go-owned references; no native API remains callable.
		observer := g.basis.observer
		observer.slot.active.CompareAndSwap(observer, nil)
		observer.rows = nil
		observer.positions = nil
		if discarded {
			return errors.Join(errErasureBasisPublication, observer.Err())
		}
		return observer.Err()
	}
	return err
}
