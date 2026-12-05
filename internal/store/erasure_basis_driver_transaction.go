package store

// Draft only. This transaction-owner seam is NOT activation or complete driver
// enrollment. Native connection/statement boundaries are supplied by this
// bundle; genuine owned-open verification and writer admission remain required.

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/scopepolicy"

	"github.com/mattn/go-sqlite3"
)

var errErasureBasisDriverEnrollment = errors.New("native transaction lacks admitted erasure basis enrollment")

// A private typed writer reserves its observer budget BEFORE BEGIN. This is
// only a provisional owner envelope, not WritePolicy admission. The writer
// binds its actual original admission after candidate reads but BEFORE DML.
// There is no exported caller-facts constructor or automatic admission.
// admitCatalog must extend/reuse that writer's real admission with exact catalog
// cost on this executor; a generic 'return nil' callback is not an authority.
type erasureBasisDriverClaim struct {
	maxRows, maxKeyBytes int
	admission            atomic.Pointer[erasureBasisDriverAdmission]
	used                 atomic.Bool
}

type erasureBasisDriverAdmission struct {
	admitCatalog func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error
	// The real writer supplies its retained policy admission and finite projection
	// budgets, not sessions or selectors already tied to a different executor.
	policyAdmission                       scopepolicy.Admission
	maxProjectionRows, maxProjectionBytes int64
}

// This gate is composed into leaseCommitSlot.admit, never installed as another
// SQLite commit hook. Callbacks read only in-memory state, never execute SQL.
type erasureBasisDriverCommitGate struct {
	ctx         context.Context
	ready       atomic.Bool
	publication *erasureBasisPublication
}

func (g *erasureBasisDriverCommitGate) admit() int {
	if g == nil || g.ctx == nil || g.ctx.Err() != nil || !g.ready.Load() {
		return 1
	}
	if g.publication == nil || g.publication.observer == nil || g.publication.observer.Err() != nil {
		return 1
	}
	return 0
}

type erasureBasisDriverTx struct {
	// Set only while preparing one SQL statement with the private owner token.
	// It never authorizes updates, deletes, or basis publication tables.
	originalIssuanceInsert bool
	bootstrapReceipt       *erasureBasisBootstrapCommitted
	guardDependencyWrites  bool
	native                 driver.Tx
	conn                   *sqlite3.SQLiteConn
	publication            *erasureBasisPublication
	dependencies           erasureBasisDependencyRegistry
	claim                  *erasureBasisDriverClaim
	gate                   *erasureBasisDriverCommitGate
	// The actual per-connection dispatcher owns install/remove. Removal must be
	// compare-and-swap so an older owner cannot clear its successor's gate.
	releaseGate func(*erasureBasisDriverCommitGate)
	finished    bool
	publishing  bool
}

type erasureOriginalInsertKey struct{}

func (t *erasureBasisDriverTx) permitsOriginalInsert(op int, table string) bool {
	if t == nil || !t.originalIssuanceInsert || op != sqlite3.SQLITE_INSERT {
		return false
	}
	switch table {
	case "erasure_issuances", "erasure_issuance_components", "erasure_issuance_chunks":
		return true
	}
	return false
}

// Run from leaseSQLiteConn.BeginTx AFTER the real native BEGIN and BEFORE
// returning the transaction to database/sql. Never call inside a SQLite hook.
// The activation lookup is in the native transaction, so it cannot race an
// earlier out-of-transaction cached absence of sequence 1.
func enrollErasureBasisDriverTx(ctx context.Context, conn *sqlite3.SQLiteConn, native driver.Tx,
	slot *erasureBasisMutationSlot, claim *erasureBasisDriverClaim,
	installGate func(*erasureBasisDriverCommitGate) bool,
	releaseGate func(*erasureBasisDriverCommitGate),
	verifyBootstrap func(context.Context, erasureBasisReader) (*erasureBasisBootstrapCommitted, error)) (driver.Tx, error) {
	fail := func(err error) (driver.Tx, error) { return nil, errors.Join(err, native.Rollback()) }
	if ctx == nil || conn == nil || native == nil {
		// No owner is available to roll back when native is nil.
		if native == nil {
			return nil, errErasureBasisDriverEnrollment
		}
		return fail(errErasureBasisDriverEnrollment)
	}
	reader, err := attachErasureBasisNativeExecutor(ctx, conn)
	if err != nil {
		return fail(err)
	}
	var installed bool
	err = reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='erasure_basis_commits')`).Scan(&installed)
	if err != nil {
		reader.Detach()
		return fail(err)
	}
	var receipt *erasureBasisBootstrapCommitted
	active := false
	if installed {
		err = reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.erasure_basis_commits WHERE sequence=1 AND mode='bootstrap')`).Scan(&active)
	}
	if err == nil && active {
		if verifyBootstrap == nil {
			err = errErasureBasisDriverEnrollment
		} else {
			receipt, err = verifyBootstrap(ctx, reader)
		}
	}
	reader.Detach()
	if err != nil {
		return fail(err)
	}
	if !active {
		// No catalog side writes or new admission before the sealed activation.
		return native, nil
	}
	// Explicit owner-read transactions use the existing query_only path instead.
	// An unenrolled ordinary BeginTx fails closed; it cannot receive an implicit
	// claim merely because it has a Context or opts.ReadOnly (SQLite ignores the
	// latter unless our owner actually enables query_only).
	if slot == nil || claim == nil || claim.maxRows < 1 || claim.maxKeyBytes < 1 ||
		installGate == nil || releaseGate == nil ||
		!claim.used.CompareAndSwap(false, true) {
		return fail(errErasureBasisDriverEnrollment)
	}
	publication, err := attachErasureBasisPublication(ctx, conn, slot, claim.maxRows, claim.maxKeyBytes)
	if err != nil {
		return fail(err)
	}
	gate := &erasureBasisDriverCommitGate{ctx: ctx, publication: publication}
	if !installGate(gate) {
		publication.native.Detach()
		rollbackErr := native.Rollback()
		publication.detached = true
		releaseErr := publication.releaseAfterCompletion()
		return nil, errors.Join(errErasureBasisDriverEnrollment, rollbackErr, releaseErr)
	}
	owner := &erasureBasisDriverTx{native: native, conn: conn, publication: publication,
		claim: claim, gate: gate, releaseGate: releaseGate}
	// Authenticate the retained receipt on the actual attached owner, before
	// returning this transaction or allowing a statement/admission to execute.
	if receipt == nil {
		return nil, errors.Join(errErasureBasisDriverEnrollment, owner.Rollback())
	}
	if err = receipt.verifyPinned(ctx, owner.publication.exec); err != nil {
		return nil, errors.Join(err, owner.Rollback())
	}
	owner.bootstrapReceipt = receipt
	return owner, nil
}

// Called by a trusted writer through its reserved connection owner, immediately
// after its existing original WritePolicy admission. The closure must retain
// the real owner/lease/intent and charge the additional complete catalog cost.
// Only the statement dispatcher described in the accompanying note can enforce
// pre-DML admission (including derived writes); this row check is not a substitute.
func (t *erasureBasisDriverTx) bindOriginalAdmission(admission erasureBasisDriverAdmission) error {
	if t == nil {
		return errErasureBasisDriverEnrollment
	}
	fail := func(err error) error { return errors.Join(err, t.Rollback()) }
	if t.finished || t.gate == nil || t.claim == nil || t.gate.ready.Load() ||
		t.bootstrapReceipt == nil || t.claim.admission.Load() != nil ||
		t.publication == nil || t.publication.ctx == nil || t.publication.observer == nil || t.publication.ctx.Err() != nil ||
		t.publication.observer.Err() != nil || len(t.publication.observer.rows) != 0 {
		return fail(errErasureBasisDriverEnrollment)
	}
	guards, policy, err := erasureBasisDriverProjectionSessions(t.publication, admission)
	if err != nil {
		return fail(err)
	}
	// Compile only on the publication executor whose lifetime spans native DML
	// and seal. No registry or bound closure crosses the detached bootstrap reader.
	dependencies, err := erasureBasisProductionRedactionCompleteRegistry(guards, policy)
	if err != nil {
		return fail(err)
	}
	dependencies, err = copyErasureBasisDriverDependencies(t.publication.ctx, dependencies)
	if err != nil {
		return fail(err)
	}
	if !t.claim.admission.CompareAndSwap(nil, &admission) {
		return fail(errErasureBasisDriverEnrollment)
	}
	t.dependencies = dependencies
	return nil
}

func erasureBasisDriverProjectionSessions(p *erasureBasisPublication, admission erasureBasisDriverAdmission) (*guardProjectionSession, *policyScopeProjection, error) {
	if p == nil || p.ctx == nil || p.exec == nil || p.detached ||
		admission.admitCatalog == nil || admission.policyAdmission == nil ||
		admission.maxProjectionRows < 1 || admission.maxProjectionBytes < 8192 {
		return nil, nil, errErasureBasisDriverEnrollment
	}
	if err := p.ctx.Err(); err != nil {
		return nil, nil, err
	}
	guards := &guardProjectionSession{ctx: p.ctx, exec: p.exec,
		maxRows: admission.maxProjectionRows, maxBytes: admission.maxProjectionBytes, admit: admission.admitCatalog}
	policy := &policyScopeProjection{ctx: p.ctx, exec: p.exec,
		maxRows: admission.maxProjectionRows, maxBytes: admission.maxProjectionBytes, admission: admission.policyAdmission}
	return guards, policy, nil
}

// Read-only in-memory pre-execution gate for an already classified native write.
// Must be called for every writable prepared execution, not just at Prepare.
func (t *erasureBasisDriverTx) beforeNativeWrite() error {
	if t == nil || t.finished || t.claim == nil || t.gate == nil || t.publication == nil || t.publication.ctx == nil || t.publication.observer == nil || t.claim.admission.Load() == nil ||
		t.publication.ctx.Err() != nil || t.publication.observer.Err() != nil ||
		t.gate.ready.Load() || t.publication.detached {
		return errErasureBasisDriverEnrollment
	}
	return nil
}

func (t *erasureBasisDriverTx) Commit() error {
	if t == nil || t.finished || t.claim == nil || t.gate == nil || t.publication == nil || t.publication.native == nil || t.native == nil || t.conn == nil || t.releaseGate == nil {
		return errErasureBasisDriverEnrollment
	}
	// All capture, cost admission, sealing and exact seal existence queries run
	// here BEFORE native Commit. The SQLite hook only checks the ready gate and
	// the already-existing lease guard.
	admission := t.claim.admission.Load()
	if admission == nil {
		return errors.Join(errErasureBasisDriverEnrollment, t.Rollback())
	}
	t.publishing = true
	publishErr := t.publication.publishDependencyUsing(admission.admitCatalog, t.dependencies)
	t.publishing = false
	if err := publishErr; err != nil {
		return errors.Join(err, t.Rollback())
	}
	if err := t.publication.validateBeforeCompletion(); err != nil {
		return errors.Join(err, t.Rollback())
	}
	if err := t.publication.detachBeforeCompletion(); err != nil {
		return errors.Join(err, t.Rollback())
	}
	t.gate.ready.Store(true)
	err := t.native.Commit()
	// SQLiteTx.Commit rolls back on failed COMMIT; never replace the native owner.
	return errors.Join(err, t.finish())
}

func (t *erasureBasisDriverTx) Rollback() error {
	if t == nil || t.finished || t.claim == nil || t.gate == nil || t.publication == nil || t.publication.native == nil || t.native == nil || t.conn == nil || t.releaseGate == nil {
		return errErasureBasisDriverEnrollment
	}
	t.gate.ready.Store(false)
	if !t.publication.detached {
		t.publication.native.Detach()
		t.publication.detached = true
	}
	return errors.Join(t.native.Rollback(), t.finish())
}

func (t *erasureBasisDriverTx) finish() error {
	if t == nil || t.conn == nil || t.publication == nil || t.releaseGate == nil {
		return errErasureBasisDriverEnrollment
	}
	t.finished = true
	if !t.conn.AutoCommit() {
		// Never release an active owner into a reusable pool on failed cleanup.
		// Close is the caller/connection wrapper's obligation in this failure case.
		return errErasureBasisDriverEnrollment
	}
	err := t.publication.releaseAfterCompletion()
	t.releaseGate(t.gate)
	return err
}

// The transaction-local reviewed constructor must cover every native family.
// A verified journal receipt does not certify partial dependency rules. Copy
// before native DML so the transaction keeps its exact compiled selector cohort.
func copyErasureBasisDriverDependencies(ctx context.Context, registry erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if ctx == nil {
		return nil, errErasureBasisDriverEnrollment
	}
	native, err := erasureBasisNativeRegistry(ctx)
	if err != nil {
		return nil, err
	}
	if len(native) != len(registry) {
		return nil, errErasureBasisDependencyUncovered
	}
	// Derive readiness from the actual closed composer, never a caller claim.
	// This is dependency completeness only, not all-writer enrollment authority.
	residual, err := erasureBasisDependencyResidual(registry)
	if err != nil {
		return nil, err
	}
	if len(residual) != 0 {
		return nil, fmt.Errorf("%w: incomplete native families (%d): %s", errErasureBasisDependencyUncovered, len(residual), strings.Join(residual, ","))
	}
	copy := make(erasureBasisDependencyRegistry, len(native))
	for family := range native {
		rule, ok := registry[family]
		if !ok || !rule.complete {
			return nil, errErasureBasisDependencyUncovered
		}
		for _, selector := range rule.selectors {
			if selector == nil {
				return nil, errErasureBasisDependencyUncovered
			}
		}
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		copy[family] = rule
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return copy, nil
}
