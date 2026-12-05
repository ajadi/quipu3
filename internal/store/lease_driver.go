package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"

	"github.com/mattn/go-sqlite3"
)

const leaseSQLiteDriverName = "quipu-store-sqlite3"

// Store leases own their rollback. Ordinary transactions on this same driver
// still use database/sql's normal cancellable transaction lifetime.
type leaseSQLiteDriver struct{ sqlite3.SQLiteDriver }
type leaseSQLiteConn struct {
	*sqlite3.SQLiteConn
	commitLease        leaseCommitSlot // installed once; belongs to this physical connection
	queryOnlyUncertain bool
	basisMutations     erasureBasisMutationSlot // one dispatcher per physical connection
	basisOwner         *erasureBasisDriverTx
	basisUncertain     bool
	// Cache only positive catalog existence; bootstrap activation stays fresh.
	basisCatalogInstalled bool
	// Installed ONLY by the future independently verified bootstrap owner.
	// A row at sequence 1 is not a capability. Nil always blocks enrollment.
	verifyBootstrap  func(context.Context, erasureBasisReader) (*erasureBasisBootstrapCommitted, error)
	internalBoundary bool
	// purpose is set only on an integrity operation's own connection, never on
	// a pool connection; it is consulted before the basis rules.
	purpose atomic.Pointer[soloIntegrityPurpose]
	// closeGuard defers the native close while a backup handle uses this
	// connection, including a database/sql discard.
	closeGuard leaseCloseGuard
}
type leaseLifetimeKey struct{}
type leaseReadKey struct{}
type leaseLifetimeToken struct{ parent context.Context }

func init() { sql.Register(leaseSQLiteDriverName, &leaseSQLiteDriver{}) }

func (d *leaseSQLiteDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.SQLiteDriver.Open(name)
	if err != nil {
		return nil, err
	}
	sqlite, ok := conn.(*sqlite3.SQLiteConn)
	if !ok {
		return nil, errors.Join(errors.New("store requires the pinned SQLite connection"), conn.Close())
	}
	if err := sqlite.RegisterFunc("quipu_erasure_copy_id", erasureRetainedCopyID, true); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	adapter := &leaseSQLiteConn{SQLiteConn: sqlite}
	adapter.commitLease.connection = sqlite
	sqlite.RegisterCommitHook(adapter.commitLease.admit)
	sqlite.RegisterAuthorizer(adapter.authorizeBasisSQL)
	return adapter, nil
}

func leaseLifetimeContext(parent context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(parent), leaseLifetimeKey{}, leaseLifetimeToken{parent})
}

func leaseBeginArguments(ctx context.Context, opts driver.TxOptions) (context.Context, driver.TxOptions) {
	if token, ok := ctx.Value(leaseLifetimeKey{}).(leaseLifetimeToken); ok {
		ctx = token.parent
	}
	return ctx, opts
}

func (c *leaseSQLiteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c == nil || c.SQLiteConn == nil || ctx == nil {
		return nil, errErasureBasisDriverEnrollment
	}
	ctx, opts = leaseBeginArguments(ctx, opts)
	// Every route, including query_only leases, rejects an unfinished owner or
	// failed cleanup before executing even connection-local PRAGMA/BEGIN.
	if !c.IsValid() {
		return nil, driver.ErrBadConn
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if readLease, _ := ctx.Value(leaseReadKey{}).(bool); opts.ReadOnly && readLease {
		// PRAGMA changes the flag at prepare time, even if cancellation makes
		// execution report an error. Cleanup must therefore cover both failures.
		c.queryOnlyUncertain = true
		if _, err := c.boundaryExec(ctx, "PRAGMA query_only=ON"); err != nil {
			return nil, errors.Join(err, c.resetQueryOnly())
		}
		if _, err := c.boundaryExec(ctx, "BEGIN DEFERRED"); err != nil {
			return nil, errors.Join(err, c.resetQueryOnly())
		}
		c.commitLease.trustedRead.Store(true)
		return &leaseReadTx{conn: c}, nil
	}
	active, err := c.basisMarker(ctx)
	if err != nil {
		return nil, err
	}
	if active {
		c.commitLease.basisRequired.Store(true)
	}
	c.internalBoundary = true
	native, err := c.SQLiteConn.BeginTx(ctx, opts)
	c.internalBoundary = false
	if err != nil {
		return nil, err
	}
	boundary := &leaseBasisBoundaryTx{conn: c, native: native}
	claim, _ := ctx.Value(erasureBasisDriverClaimKey{}).(*erasureBasisDriverClaim)
	enrolled, err := enrollErasureBasisDriverTx(ctx, c.SQLiteConn, boundary, &c.basisMutations, claim,
		func(g *erasureBasisDriverCommitGate) bool { return (&c.commitLease).basis.CompareAndSwap(nil, g) },
		func(g *erasureBasisDriverCommitGate) {
			(&c.commitLease).basis.CompareAndSwap(g, nil)
			c.basisOwner = nil
		}, c.verifyBootstrap)
	if err != nil {
		return nil, err
	}
	if owner, ok := enrolled.(*erasureBasisDriverTx); ok {
		c.commitLease.basisRequired.Store(true)
		c.basisOwner = owner
	}
	return enrolled, nil
}

// database/sql calls Validator before returning a connection to its pool,
// including ordinary transactions which do not use closeLeaseConnection.
// An owner/slot surviving failed cleanup is never cleared to make it reusable.
func (c *leaseSQLiteConn) IsValid() bool {
	return c != nil && c.SQLiteConn != nil && !c.closeRequested() &&
		!c.queryOnlyUncertain && !c.basisUncertain && c.basisOwner == nil &&
		(&c.commitLease).active.Load() == nil && (&c.commitLease).basis.Load() == nil && c.AutoCommit()
}

// No SQL is issued while resetting a poisoned connection. ErrBadConn asks
// database/sql to discard it; the original owner must perform its own cleanup.
func (c *leaseSQLiteConn) ResetSession(ctx context.Context) error {
	if !c.IsValid() {
		return driver.ErrBadConn
	}
	if ctx == nil {
		return errErasureBasisDriverEnrollment
	}
	return ctx.Err()
}

var _ driver.Validator = (*leaseSQLiteConn)(nil)
var _ driver.SessionResetter = (*leaseSQLiteConn)(nil)

func (c *leaseSQLiteConn) resetQueryOnly() error {
	_, err := c.boundaryExec(context.Background(), "PRAGMA query_only=OFF")
	if err == nil {
		c.queryOnlyUncertain = false
	}
	return err
}

// SQLite backup cannot use a source connection holding a write transaction.
// A deferred read transaction pins the WAL view without acquiring write intent.
type leaseReadTx struct{ conn *leaseSQLiteConn }

func (t *leaseReadTx) finish(statement string) error {
	if t == nil || t.conn == nil || t.conn.SQLiteConn == nil {
		return errErasureBasisDriverEnrollment
	}
	_, err := t.conn.boundaryExec(context.Background(), statement)
	if err != nil && statement == "COMMIT" {
		_, rollbackErr := t.conn.boundaryExec(context.Background(), "ROLLBACK")
		err = errors.Join(err, rollbackErr)
	}
	if t.conn.AutoCommit() {
		t.conn.commitLease.trustedRead.Store(false)
	}
	resetErr := t.conn.resetQueryOnly()
	if !t.conn.AutoCommit() {
		t.conn.basisUncertain = true
	}
	return errors.Join(err, resetErr)
}

func (t *leaseReadTx) Commit() error   { return t.finish("COMMIT") }
func (t *leaseReadTx) Rollback() error { return t.finish("ROLLBACK") }

// Private writer contexts carry a pre-reserved observer budget, never arbitrary
// caller metadata. Binding actual original admission remains the writer's duty.
type erasureBasisDriverClaimKey struct{}

// This wrapper is the only transaction-boundary bypass. It cannot bypass the
// readiness/lease commit hook, and never stays enabled across caller execution.
type leaseBasisBoundaryTx struct {
	conn   *leaseSQLiteConn
	native driver.Tx
}

func (t *leaseBasisBoundaryTx) Commit() error   { return t.finish(true) }
func (t *leaseBasisBoundaryTx) Rollback() error { return t.finish(false) }
func (t *leaseBasisBoundaryTx) finish(commit bool) error {
	if t == nil || t.conn == nil || t.native == nil {
		return errErasureBasisDriverEnrollment
	}
	t.conn.internalBoundary = true
	var err error
	if commit {
		err = t.native.Commit()
	} else {
		err = t.native.Rollback()
	}
	t.conn.internalBoundary = false
	if !t.conn.AutoCommit() {
		t.conn.basisUncertain = true
	}
	return err
}
func (c *leaseSQLiteConn) boundaryExec(ctx context.Context, query string) (driver.Result, error) {
	if c == nil || ctx == nil {
		return nil, errErasureBasisDriverEnrollment
	}
	c.internalBoundary = true
	result, err := c.SQLiteConn.ExecContext(ctx, query, nil)
	c.internalBoundary = false
	return result, err
}

// This marker is ONLY a reason to require the independent verifier. It neither
// creates nor caches bootstrap permission. A trusted verifier must compare exact
// original inventory/cut/schema/core with independently retained journal anchor,
// prove authority, and bind this transaction before attach can succeed.
func (c *leaseSQLiteConn) basisMarker(ctx context.Context) (bool, error) {
	if c == nil || c.SQLiteConn == nil || ctx == nil {
		return false, errErasureBasisDriverEnrollment
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	exists := func(q string) (bool, error) {
		rows, err := c.SQLiteConn.QueryContext(ctx, q, nil)
		if err != nil {
			return false, err
		}
		values := make([]driver.Value, 1)
		err = rows.Next(values)
		closeErr := rows.Close()
		if err != nil {
			return false, errors.Join(err, closeErr)
		}
		n, ok := values[0].(int64)
		if !ok || (n != 0 && n != 1) {
			return false, errErasureBasisDriverEnrollment
		}
		return n == 1, closeErr
	}
	if !c.basisCatalogInstalled {
		installed, err := exists(`SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='erasure_basis_commits')`)
		if err != nil || !installed {
			return false, err
		}
		c.basisCatalogInstalled = true
	}
	return exists(`SELECT EXISTS(SELECT 1 FROM main.erasure_basis_commits WHERE sequence=1 AND mode='bootstrap')`)
}
func erasureBasisCatalogTable(table string) bool {
	switch table {
	case "erasure_basis_commits", "erasure_basis_facts", "erasure_basis_chunks", "erasure_basis_relations", "erasure_issuances", "erasure_issuance_components", "erasure_issuance_chunks":
		return true
	}
	return false
}

// Installed once per native connection. No SQL, no independent permission, no
// replacement of lease or preupdate hooks. Native preparation uses this SAME authorizer.
// Statement-cache invariant: SQLite consults this authorizer only at prepare
// time, so a cached statement re-executes unauthorized. That is safe because the
// authorizer is permissive while the basis is inactive, and once the basis is
// active every enrolled path prepares fresh (uncached) via prepareBasisSQL.
func (c *leaseSQLiteConn) authorizeBasisSQL(op int, arg1, arg2, db string) int {
	if c == nil {
		return sqlite3.SQLITE_DENY
	}
	if p := c.purpose.Load(); p != nil && !p.permits(op, arg1, arg2, c.internalBoundary) {
		return sqlite3.SQLITE_DENY
	}
	active := c.commitLease.basisRequired.Load()
	if !active {
		return sqlite3.SQLITE_OK
	}
	switch op {
	case sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE:
		if erasureBasisGuardOwnerTable(arg1) && (c.basisOwner == nil || !c.basisOwner.guardDependencyWrites) {
			return sqlite3.SQLITE_DENY
		}
		// Unadmitted callers cannot manufacture the activating row, even before
		// enrollment. Future bootstrap installation needs its separate typed owner.
		if erasureBasisCatalogTable(arg1) && (c.basisOwner == nil || (!c.basisOwner.publishing && !(db == "main" && c.basisOwner.permitsOriginalInsert(op, arg1)))) {
			return sqlite3.SQLITE_DENY
		}
		if active && (c.basisOwner == nil || c.basisOwner.beforeNativeWrite() != nil) {
			return sqlite3.SQLITE_DENY
		}
	case sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT:
		if active && !c.internalBoundary {
			return sqlite3.SQLITE_DENY
		}
	case sqlite3.SQLITE_PRAGMA:
		if active && !(c.internalBoundary && arg1 == "query_only") {
			return sqlite3.SQLITE_DENY
		}
	case sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE:
		return sqlite3.SQLITE_OK
	default:
		if active {
			return sqlite3.SQLITE_DENY
		}
	}
	return sqlite3.SQLITE_OK
}

// Public entry points always refresh activation before native prepare. Once
// observed, activation is monotonic for this physical connection. Installation
// itself requires the exclusive owned-open fence described in HANDOFF.
// Statement-cache invariant: while the basis is inactive this returns
// handled=false and the caller may use the cached path, because
// authorizeBasisSQL is permissive then. Once active, every enrolled statement is
// prepared fresh (uncached) by PrepareSingleContext, so it is always authorized.
func (c *leaseSQLiteConn) prepareBasisSQL(ctx context.Context, query string) (driver.Stmt, bool, error) {
	if c == nil || c.SQLiteConn == nil || ctx == nil || c.basisUncertain ||
		(c.basisOwner != nil && c.basisOwner.publishing) {
		return nil, false, errErasureBasisDriverEnrollment
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	active, err := c.basisMarker(ctx)
	if err != nil {
		return nil, false, err
	}
	if active {
		c.commitLease.basisRequired.Store(true)
	}
	basis := c.commitLease.basisRequired.Load()
	if !basis && c.purpose.Load() == nil {
		return nil, false, nil
	}
	if !basis {
		// An operation connection prepares every statement under its current
		// purpose, so no statement outlives a purpose change unauthorized.
		stmt, err := c.SQLiteConn.PrepareSingleContext(ctx, query)
		if err != nil {
			return nil, true, err
		}
		return stmt, true, nil
	}
	if owner, ok := ctx.Value(erasureOriginalInsertKey{}).(*erasureBasisDriverTx); ok {
		if owner == nil || owner != c.basisOwner || owner.originalIssuanceInsert || owner.beforeNativeWrite() != nil {
			return nil, true, errErasureBasisDriverEnrollment
		}
		owner.originalIssuanceInsert = true
		defer func() { owner.originalIssuanceInsert = false }()
	}
	stmt, err := c.SQLiteConn.PrepareSingleContext(ctx, query)
	if err != nil {
		return nil, true, err
	}
	native, ok := stmt.(*sqlite3.SQLiteStmt)
	if !ok || native == nil {
		if stmt != nil {
			return nil, true, errors.Join(errErasureBasisDriverEnrollment, stmt.Close())
		}
		return nil, true, errErasureBasisDriverEnrollment
	}
	// Query's deferred step could outlive owner publication. This first enrolled
	// route supports read queries and Exec DML only; writable Query refuses before
	// any sqlite3_step. Exec's synchronous statement close precedes publication.
	if !native.Readonly() && (c.basisOwner == nil || c.basisOwner.beforeNativeWrite() != nil) {
		return nil, true, errors.Join(errErasureBasisDriverEnrollment, stmt.Close())
	}
	return stmt, true, nil
}
func (c *leaseSQLiteConn) bindOriginalBasisAdmission(admission erasureBasisDriverAdmission) error {
	if c == nil || c.basisOwner == nil {
		return errErasureBasisDriverEnrollment
	}
	return c.basisOwner.bindOriginalAdmission(admission)
}
func (c *leaseSQLiteConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func leaseBasisNamed(args []driver.Value) []driver.NamedValue {
	result := make([]driver.NamedValue, len(args))
	for i, v := range args {
		result[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return result
}
func (c *leaseSQLiteConn) Exec(query string, args []driver.Value) (driver.Result, error) {
	return c.ExecContext(context.Background(), query, leaseBasisNamed(args))
}
func (c *leaseSQLiteConn) Query(query string, args []driver.Value) (driver.Rows, error) {
	return c.QueryContext(context.Background(), query, leaseBasisNamed(args))
}
func (c *leaseSQLiteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	stmt, active, err := c.prepareBasisSQL(ctx, query)
	if err != nil {
		return nil, err
	}
	if !active {
		return c.SQLiteConn.ExecContext(ctx, query, args)
	}
	result, err := stmt.(driver.StmtExecContext).ExecContext(ctx, args)
	return result, errors.Join(err, stmt.Close())
}
func (c *leaseSQLiteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	stmt, active, err := c.prepareBasisSQL(ctx, query)
	if err != nil {
		return nil, err
	}
	if !active {
		return c.SQLiteConn.QueryContext(ctx, query, args)
	}
	if !stmt.(*sqlite3.SQLiteStmt).Readonly() {
		return nil, errors.Join(errErasureBasisDriverEnrollment, stmt.Close())
	}
	rows, err := stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
	if err != nil {
		return nil, errors.Join(err, stmt.Close())
	}
	return &leaseBasisRows{Rows: rows, stmt: stmt}, nil
}
func (c *leaseSQLiteConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}
func (c *leaseSQLiteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	stmt, active, err := c.prepareBasisSQL(ctx, query)
	if err != nil {
		return nil, err
	}
	if !active {
		stmt, err = c.SQLiteConn.PrepareContext(ctx, query)
	}
	if err != nil {
		return nil, err
	}
	return &leaseBasisStmt{conn: c, native: stmt, query: query}, nil
}

type leaseBasisRows struct {
	driver.Rows
	stmt   driver.Stmt
	closed bool
}

func (r *leaseBasisRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	return errors.Join(r.Rows.Close(), r.stmt.Close())
}

type leaseBasisStmt struct {
	conn   *leaseSQLiteConn
	native driver.Stmt
	query  string
}

func (s *leaseBasisStmt) Close() error  { return s.native.Close() }
func (s *leaseBasisStmt) NumInput() int { return s.native.NumInput() }
func (s *leaseBasisStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), leaseBasisNamed(args))
}
func (s *leaseBasisStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), leaseBasisNamed(args))
}

// Reprepare under the CURRENT native authorizer on every enrolled execution.
// A statement prepared before activation cannot retain a stale control/PRAGMA
// permission. Inactive execution retains the pinned driver's native semantics.
func (s *leaseBasisStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if s == nil || s.conn == nil || s.native == nil {
		return nil, errErasureBasisDriverEnrollment
	}
	stmt, active, err := s.conn.prepareBasisSQL(ctx, s.query)
	if err != nil {
		return nil, err
	}
	if !active {
		return s.native.(driver.StmtExecContext).ExecContext(ctx, args)
	}
	result, err := stmt.(driver.StmtExecContext).ExecContext(ctx, args)
	return result, errors.Join(err, stmt.Close())
}
func (s *leaseBasisStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if s == nil || s.conn == nil || s.native == nil {
		return nil, errErasureBasisDriverEnrollment
	}
	// QueryContext owns/cleans its fresh statement, even for prepared callers.
	stmt, active, err := s.conn.prepareBasisSQL(ctx, s.query)
	if err != nil {
		return nil, err
	}
	if !active {
		return s.native.(driver.StmtQueryContext).QueryContext(ctx, args)
	}
	if !stmt.(*sqlite3.SQLiteStmt).Readonly() {
		return nil, errors.Join(errErasureBasisDriverEnrollment, stmt.Close())
	}
	rows, err := stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
	if err != nil {
		return nil, errors.Join(err, stmt.Close())
	}
	return &leaseBasisRows{Rows: rows, stmt: stmt}, nil
}

var _ driver.ConnBeginTx = (*leaseSQLiteConn)(nil)
var _ driver.ExecerContext = (*leaseSQLiteConn)(nil)
var _ driver.QueryerContext = (*leaseSQLiteConn)(nil)
var _ driver.ConnPrepareContext = (*leaseSQLiteConn)(nil)
var _ driver.StmtExecContext = (*leaseBasisStmt)(nil)
var _ driver.StmtQueryContext = (*leaseBasisStmt)(nil)
