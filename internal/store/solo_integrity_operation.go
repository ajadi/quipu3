package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloIntegrityOperation prepares one integrity.start in bounded units. It owns
// a private connection outside the Store pool, so a unit never borrows the
// Store's only pooled connection and no SQL transaction spans two units.
//
// Each unit takes the authority gate (exclusively, with the pool connection
// reserved, when it writes), begins its own transaction, samples the live
// owner, re-admits when its decisions are due, proves the store unchanged and
// only then runs its body. A unit that ends at or after its decision lifetime
// is restored and redone under fresh decisions; its results are never kept.
// Healthy progress therefore has no internal duration limit: the operation ends
// only on completion, caller cancellation or deadline, real expiry or
// revocation, a store change, a structural no-progress fault or a resource cap.
type soloIntegrityOperation struct {
	store   *Store
	db      *sql.DB
	conn    *sql.Conn
	adapter *leaseSQLiteConn
	clock   *soloIntegrityClock

	owner   soloIntakeAdmission
	current func(context.Context) (soloIntakeAdmission, error)
	admit   scopepolicy.Admission

	// lease is the one unit lease, bound to a fresh transaction per unit.
	lease *leaseTransaction
	cap   *soloSanitationCapability
	cut   *soloSanitationReadCutoff

	// Decision continuity (spec R1). decisions registers every decision key
	// any unit used; each re-admission re-resolves all of them. boundaries
	// are the activity changes of the policy records every registered
	// principal's decisions can consult: renewal timers only, never a proof.
	decisions  *soloIntegrityDecisions
	boundaries []scopepolicy.Boundary
	admitted   time.Time // effective time of the last passing continuity proof
	expires    time.Time // earliest fresh decision expiry; replaced only by readmit
	renew      bool

	// fresh is the owner as last prepared by a passing admission or renewal;
	// its expiry is the newest decision expiry, never the original one.
	fresh   soloIntakeAdmission
	base    soloIntegrityDetector
	changes int64 // expected connection-local total_changes, own zeroing included
	// written counts rows the current zeroing unit changed but has not yet
	// committed; account settles it after the unit's commit or rollback.
	written int64
	cost    [soloIntegrityUnitKinds]time.Duration

	purpose   *soloIntegrityPurpose
	committed bool // the current zeroing or final unit committed
	// writer is the final unit's job writer on the Store's pool connection,
	// reserved before the unit's own transaction begins.
	writer *leaseTransaction
	// failed lists cursor failure flags set during the current attempt, which
	// a lapse clears again: the redo repeats every check under fresh decisions.
	failed []*bool
	hooks  *soloIntegrityOperationHooks
	closed bool
	copy   *soloIntegrityCopy
	// readOnly observes a report: its fresh decisions are the read decisions
	// alone, and it never admits a write.
	readOnly bool
	// wide is the start gate's owner-wide admission (solo_integrity_owner_wide.go).
	wide bool
}

type soloIntegrityUnitKind int

const (
	soloIntegrityUnitRead soloIntegrityUnitKind = iota
	soloIntegrityUnitZero
	soloIntegrityUnitCopy
	soloIntegrityUnitFinal
	soloIntegrityUnitKinds
)

// Package-private test seams. Production entrypoints do not install them.
// lifetime only shortens decisions; clock replaces the operation's time source.
type soloIntegrityOperationHooks struct {
	lifetime   time.Duration
	clock      func() (time.Time, time.Duration)
	beforeBody func(context.Context, *soloIntegrityOperation, soloIntegrityUnitKind) error
	afterBody  func(context.Context, *soloIntegrityOperation, soloIntegrityUnitKind) error
	lapsed     func(soloIntegrityUnitKind)
	// betweenPair runs between the two writes of one FTS scratch head pair.
	betweenPair func(context.Context) error
	// fts observes the FTS cursor once it exists.
	fts func(*soloIntegrityFTSCursor)
	// constructed observes successful scratch construction before unit completion.
	constructed func(soloIntegrityStepper)
	// These seams observe the actual private-scratch/report phase boundary.
	beforeNativeScratch func(context.Context) error
	reportSourceDone    func(context.Context) error
	// reportArtifactOpened observes the real private SQL owner after attachment.
	reportArtifactOpened func(context.Context, *soloIntegrityReportArtifact) error
	// reportOriginalProbe observes the original-payload second-query boundary.
	reportOriginalProbe func(context.Context)
	jobWork             func(context.Context, *soloIntegrityJobAdmission) error
	nativeRows          func(context.Context) error
	catalogRows         func(context.Context, *soloIntegrityContentCatalogCursor) error
	afterZeroWrite      func(context.Context, *soloIntegrityOperation) error
	afterZeroCommit     func(context.Context, *soloIntegrityOperation) error
	afterZeroAccount    func(context.Context, *soloIntegrityOperation) error
}

type soloIntegrityOperationHooksKey struct{}

type soloIntegrityCallerContextKey struct{}

// soloIntegrityCallerContext separates private scratch work, whose lifetime is
// the actual caller's, from live-source SQL under the current armed unit lease.
// The saved context retains this operation's clock and decision registry.
func soloIntegrityCallerContext(ctx context.Context) context.Context {
	if caller, ok := ctx.Value(soloIntegrityCallerContextKey{}).(context.Context); ok {
		return caller
	}
	return ctx
}

// The detector observes every commit that can change what a unit proved:
// foreign commits (data_version), own changes (total_changes, accounted
// exactly), schema, journal mode, page layout, policy epoch and core identity.
// Its foreign baselines are fixed when the operation opens and never renewed.
type soloIntegrityDetector struct {
	adapter                             *leaseSQLiteConn
	dataVersion, changes, schema, epoch int64
	pages, freelist                     int64
	journal, core, roots                string
}

var errSoloIntegrityLapse = errors.New("integrity unit outlasted its authorization decision")

// soloIntegrityLapseError is the typed internal-expiry result of an operation
// lease check. It carries the lease's own expiry error for its code.
type soloIntegrityLapseError struct{ expired error }

func (e *soloIntegrityLapseError) Error() string   { return errSoloIntegrityLapse.Error() }
func (e *soloIntegrityLapseError) Unwrap() []error { return []error{e.expired, errSoloIntegrityLapse} }

func soloIntegrityChanged(what string) error {
	return domain.Fail("conflict", "the store changed during integrity.start: "+what)
}

// soloIntegrityNoProgress is structural: an admitted, non-lapsed unit body
// neither finished nor advanced its progress coordinate. A lapse is never one.
func soloIntegrityNoProgress() error {
	return domain.Fail("not_available", "integrity unit did not advance its progress coordinate")
}

// soloIntegrityUnitLapses bounds consecutive lapses of one unit. After the
// first lapse every attempt starts under freshly issued decisions, so a unit
// that still lapses cannot finish within a whole decision lifetime: redoing
// it again would only spin, taking the gate each time. It is a count of
// attempts that restored the same checkpoint, not a duration.
const soloIntegrityUnitLapses = 8

func soloIntegrityUnitTooSlow() error {
	return domain.Fail("not_available", "integrity unit did not finish within a fresh authorization lifetime")
}

// openSoloIntegrityOperation admits a local owner only: the owner callback of
// that profile samples file-system and context state alone, which is what a
// native backup Step may call. A client owner is refused before any copy.
func (s *Store) openSoloIntegrityOperation(ctx context.Context, owner soloIntakeAdmission, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission) (*soloIntegrityOperation, error) {
	if admit == nil {
		return nil, sanitationUnavailable()
	}
	return s.openSoloIntegrityOperationMode(ctx, owner, current, admit, false)
}

// openSoloIntegrityObserver opens a read-only operation that only renews a
// report's read authority and observes the store; it admits no write.
func (s *Store) openSoloIntegrityObserver(ctx context.Context, owner soloIntakeAdmission, current func(context.Context) (soloIntakeAdmission, error)) (*soloIntegrityOperation, error) {
	return s.openSoloIntegrityOperationMode(ctx, owner, current, nil, true)
}

func (s *Store) openSoloIntegrityOperationMode(ctx context.Context, owner soloIntakeAdmission, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission, readOnly bool) (op *soloIntegrityOperation, err error) {
	if s == nil || current == nil || owner.kind != "local" || owner.token != "" || domain.ValidateSoloID(owner.id) != nil || owner.principal == "" || owner.binding == "" {
		return nil, sanitationUnavailable()
	}
	owner.selector.RelatedScopes = slices.Clone(owner.selector.RelatedScopes)
	op = &soloIntegrityOperation{store: s, clock: newSoloIntegrityClock(), owner: owner, current: current, admit: admit, readOnly: readOnly, decisions: newSoloIntegrityDecisions()}
	op.decisions.changed = op.decisionRegistered
	if h, ok := ctx.Value(soloIntegrityOperationHooksKey{}).(*soloIntegrityOperationHooks); ok && h != nil {
		op.hooks = h
		if h.clock != nil {
			op.clock.read = h.clock
		}
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, op.close())
			op = nil
		}
	}()
	query := url.Values{"_foreign_keys": {"on"}, "_busy_timeout": {"5000"}, "_txlock": {"immediate"}, "_synchronous": {"FULL"}, "_stmt_cache_size": {"0"}, "mode": {"rw"}}
	if op.db, err = sql.Open(leaseSQLiteDriverName, sqliteFileURI(s.path, query)); err != nil {
		return op, err
	}
	op.db.SetMaxOpenConns(1)
	if op.conn, err = op.db.Conn(ctx); err != nil {
		return op, err
	}
	if err = op.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return domain.Fail("storage_error", "integrity operation requires the Store SQLite adapter")
		}
		op.adapter = adapter
		return nil
	}); err != nil {
		return op, err
	}
	op.lease = &leaseTransaction{store: s, conn: op.conn, operation: op, closed: true}
	op.cap = &soloSanitationCapability{store: s, owner: owner, current: current, admit: admit, op: op}
	op.cut = &soloSanitationReadCutoff{op: op, cap: op.cap, lease: op.lease}
	op.lease.sanitationCutoff = op.cut
	// The first unit captures every fixed baseline and the initial decisions.
	err = op.unit(ctx, soloIntegrityUnitRead, nil, nil)
	return op, err
}

// unit runs one bounded body under the full unit protocol. save checkpoints
// the state the body may change. An attempt whose result is internal expiry
// only is restored, its checkpoint released, and redone from the gate under
// fresh decisions; that is not a refusal. Every other result, including a
// definitive error from a unit that also lapsed, ends the unit. The loop ends
// on caller cancellation or deadline, real expiry or revocation (a fresh
// re-admission refuses), a store change, a structural fault, completion, or
// soloIntegrityUnitLapses consecutive lapses; between attempts it holds
// nothing.
func (op *soloIntegrityOperation) unit(ctx context.Context, kind soloIntegrityUnitKind, save func(*soloIntegrityCheckpoint), body func(context.Context) error) error {
	for lapses := 0; ; lapses++ {
		if err := soloIntegrityContextError(ctx); err != nil {
			return err
		}
		if lapses == soloIntegrityUnitLapses {
			return soloIntegrityUnitTooSlow()
		}
		cp := &soloIntegrityCheckpoint{}
		if save != nil {
			save(cp)
			if cp.failed != nil {
				cp.restore()
				return cp.failed
			}
		}
		op.failed = op.failed[:0]
		err := op.attempt(ctx, kind, body)
		if err == nil || !soloIntegrityLapsed(err) {
			cp.release()
			return err
		}
		if kind == soloIntegrityUnitZero && !op.committed {
			// A refused page write may have advanced the counter by at most
			// this unit's one attempted page; nothing else may have.
			if e := op.account(ctx, 0, 1); e != nil {
				cp.restore()
				return e
			}
		}
		// Restoring also releases the checkpoint's scratch savepoints.
		cp.restore()
		for _, flag := range op.failed {
			*flag = false
		}
		op.renew = true
		if op.hooks != nil && op.hooks.lapsed != nil {
			op.hooks.lapsed(kind)
		}
	}
}

func (op *soloIntegrityOperation) attempt(parent context.Context, kind soloIntegrityUnitKind, body func(context.Context) error) (err error) {
	if op == nil || op.closed {
		return sanitationUnavailable()
	}
	if err = soloIntegrityContextError(parent); err != nil {
		return err
	}
	s := op.store
	ctx := withSoloIntegrityDecisions(withSoloAuthorityClock(parent, op.clock), op.decisions)
	ctx = context.WithValue(ctx, soloIntegrityCallerContextKey{}, ctx)
	// 1. Gate: exclusive for a unit that writes or commits the job.
	if kind == soloIntegrityUnitZero || kind == soloIntegrityUnitFinal {
		if err = s.authority.LockContext(ctx); err != nil {
			return err
		}
		defer s.authority.Unlock()
	} else {
		if err = s.authority.RLockContext(ctx); err != nil {
			return err
		}
		defer s.authority.RUnlock()
	}
	// 2. A zeroing unit reserves the Store's pool connection, so no Store
	// writer queues a commit on top of it. The final unit reserves it as its
	// job writer inside the body.
	if kind == soloIntegrityUnitZero {
		primary, e := s.db.Conn(ctx)
		if e != nil {
			return e
		}
		defer primary.Close()
	}
	if kind == soloIntegrityUnitFinal {
		writer, e := s.beginLeaseTransaction(ctx)
		if e != nil {
			return e
		}
		op.writer = writer
		defer func() {
			err = errors.Join(err, writer.close())
			op.writer = nil
		}()
	}
	started := op.clock.now()
	// 3. Begin on the operation's own connection.
	if err = op.begin(ctx, kind); err != nil {
		return err
	}
	op.committed, op.written = false, 0
	defer func() { err = errors.Join(err, op.endUnitTransaction(op.lease)) }()
	// 4. Live owner sample.
	if err = op.sample(ctx); err != nil {
		return err
	}
	// 5. Fresh decisions when due, then arm the unit lease with them.
	if op.base.adapter == nil {
		if err = op.baseline(ctx); err != nil {
			return err
		}
	} else if kind == soloIntegrityUnitFinal || op.renew || !op.clock.now().Add(op.cost[kind]).Before(op.expires) {
		if err = op.readmit(ctx); err != nil {
			return err
		}
	}
	cancellation := newSoloIntegrityCancellation(ctx, op.clock, op.expires)
	defer cancellation.close()
	op.lease.unitCancellation = cancellation
	if op.writer != nil {
		op.writer.unitCancellation = cancellation
	}
	if _, err = op.lease.arm(op.expires); err != nil {
		if !op.clock.now().Before(op.expires) {
			return errSoloIntegrityLapse
		}
		return err
	}
	if op.writer != nil {
		op.writer.clock = op.clock
		if _, err = op.writer.arm(op.expires); err != nil {
			return err
		}
	}
	// Live source SQL (including the detector) receives the stable armed
	// context. Only private scratch paths explicitly recover the real caller.
	ctx = op.lease.ctx
	defer func() { err = soloIntegrityWorkError(ctx, err) }()

	// 6. The store is still exactly what earlier units proved.
	if err = op.detect(ctx); err != nil {
		return err
	}
	if body == nil {
		return nil
	}
	if op.hooks != nil && op.hooks.beforeBody != nil {
		if err = op.hooks.beforeBody(ctx, op, kind); err != nil {
			return err
		}
	}
	// 7. Body.
	err = soloIntegrityWorkError(ctx, body(ctx))
	if err == nil && op.hooks != nil && op.hooks.afterBody != nil {
		err = op.hooks.afterBody(ctx, op, kind)
	}
	// A committed unit already succeeded: a cancellation arriving after its
	// commit cannot turn the durable result into a failure.
	if e := soloIntegrityContextError(parent); e != nil && !(op.committed && err == nil) {
		return e
	}
	// A definitive result wins over a simultaneous internal expiry: only a
	// body that succeeded, or failed solely on that expiry, lapses. A unit
	// whose decision lapsed before it ended keeps nothing it read; a
	// committed unit was admitted by the commit hook itself.
	lapsed := !op.committed && !op.clock.now().Before(op.lease.expires)
	if err != nil {
		if lapsed && soloIntegrityLapsed(err) {
			// The unit lease's own deadline interrupted a statement; the
			// caller's context is still live (checked above).
			return errSoloIntegrityLapse
		}
		return err
	}
	if lapsed {
		return errSoloIntegrityLapse
	}
	op.cost[kind] = op.clock.now().Sub(started)
	return nil
}

func (op *soloIntegrityOperation) begin(ctx context.Context, kind soloIntegrityUnitKind) error {
	g := op.lease
	if !g.closed {
		return sanitationUnavailable()
	}
	// The physical connection must be the one every baseline was read on.
	if err := op.conn.Raw(func(raw any) error {
		if raw != any(op.adapter) {
			return soloIntegrityChanged("operation connection replaced")
		}
		return nil
	}); err != nil {
		if errors.Is(err, sql.ErrConnDone) {
			return soloIntegrityChanged("operation connection replaced")
		}
		return err
	}
	purpose := soloIntegrityPurposeRead
	if kind == soloIntegrityUnitZero {
		purpose = soloIntegrityPurposeZero
	}
	// No statement or transaction is open: the purpose changes between units.
	op.adapter.setPurpose(purpose)
	op.purpose = purpose
	var parent context.Context
	var tx *sql.Tx
	var err error
	if kind == soloIntegrityUnitZero {
		parent = ctx
		tx, err = op.conn.BeginTx(leaseLifetimeContext(parent), nil)
	} else {
		parent = context.WithValue(ctx, leaseReadKey{}, true)
		tx, err = op.conn.BeginTx(leaseLifetimeContext(parent), &sql.TxOptions{ReadOnly: true})
	}
	if err != nil {
		return err
	}
	g.tx, g.parent, g.closed, g.committed, g.rejected, g.ctx, g.cancel, g.slot = tx, parent, false, false, nil, nil, nil, nil
	g.unitCancellation = nil
	return nil
}

// endUnitTransaction ends the current unit transaction. The connection stays
// owned by the operation; a connection left in a transaction is never reused.
func (op *soloIntegrityOperation) endUnitTransaction(g *leaseTransaction) error {
	if g == nil || g != op.lease || g.closed {
		return nil
	}
	g.closed = true
	var err error
	if g.tx != nil {
		if e := g.tx.Rollback(); e != nil && !errors.Is(e, sql.ErrTxDone) {
			err = e
		}
	}
	// g.tx keeps the finished transaction, as a closed lease always does: a
	// stale use reports ErrTxDone rather than reaching a nil transaction.
	if g.slot != nil {
		g.slot.active.CompareAndSwap(g, nil)
		g.slot = nil
	}
	if g.cancel != nil {
		g.cancel()
	}
	g.ctx, g.cancel, g.unitCancellation = nil, nil, nil
	if op.adapter != nil && !op.closed {
		if inspect := op.conn.Raw(func(any) error {
			if op.adapter.closeRequested() || !op.adapter.AutoCommit() || op.adapter.queryOnlyUncertain {
				return soloIntegrityChanged("operation transaction did not end")
			}
			return nil
		}); inspect != nil {
			err = errors.Join(err, inspect)
			op.poison()
		}
	}
	return err
}

func (op *soloIntegrityOperation) poison() {
	op.closed = true
}

func (op *soloIntegrityOperation) sample(ctx context.Context) error {
	actual, err := op.current(ctx)
	if err != nil {
		return err
	}
	if !op.cap.matches(actual) {
		return sanitationUnavailable()
	}
	return soloIntegrityContextError(ctx)
}

// rootOperations are the owner's own project keys, re-resolved in full and
// compared as normalized decisions at every re-admission.
var soloIntegrityRootOperations = []string{"get", "history", "write"}

// A report observer renews only the read decision its operation uses.
func (op *soloIntegrityOperation) rootOperations() []string {
	if op.readOnly {
		return []string{"get"}
	}
	return soloIntegrityRootOperations
}

// prepareOwner is the operation's fresh owner admission: the write-capable
// session preparation, or a report's read preparation plus its session.
func (op *soloIntegrityOperation) prepareOwner(ctx context.Context, tx *sql.Tx, owner *soloIntakeAdmission) error {
	if !op.readOnly {
		return owner.prepare(ctx, op.store, tx)
	}
	if err := op.store.soloIntegrityReportPrepare(ctx, tx, owner); err != nil {
		return err
	}
	var bound bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?)`, owner.id, op.store.identity, owner.principal, owner.binding, owner.selector.CurrentProject).Scan(&bound); err != nil {
		return err
	}
	if !bound {
		return domain.Fail("policy_rejected", "Solo session binding is unavailable")
	}
	return nil
}

// registerRoot resolves the owner's own project keys, which every operation
// uses, as ordinary registered decisions.
func (op *soloIntegrityOperation) registerRoot(ctx context.Context, snapshot scopepolicy.Snapshot, now time.Time) error {
	root := snapshot
	root.Objects = map[string]scopepolicy.Object{}
	for _, operation := range op.rootOperations() {
		if _, err := soloResolve(ctx, root, soloVariantRoot, op.owner.principal, &op.owner.selector, operation, now, false); err != nil {
			return err
		}
	}
	return nil
}

// baseline runs once, in the first unit: it fixes every foreign baseline and
// the initial decisions. Nothing later re-baselines them.
func (op *soloIntegrityOperation) baseline(ctx context.Context) error {
	tx := op.lease.tx
	now := op.clock.now()
	owner := op.owner
	if err := op.prepareOwner(ctx, tx, &owner); err != nil {
		return err
	}
	if owner.kind != "local" || owner.epoch < 1 {
		return sanitationUnavailable()
	}
	snapshot, _, err := op.store.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	if err = op.registerRoot(ctx, snapshot, now); err != nil {
		return err
	}
	base, err := op.observe(ctx, tx)
	if err != nil {
		return err
	}
	if base.core != op.store.identity || base.epoch != owner.epoch {
		return soloIntegrityChanged("policy epoch or identity")
	}
	op.owner.epoch, op.cap.owner.epoch = owner.epoch, owner.epoch
	op.fresh = owner
	op.base, op.changes = base, base.changes
	return op.renewed(now, owner.expiresAt, snapshot.Policy)
}

// renewed sets the next lease expiry: the earliest of every registered
// decision, the owner and the next policy boundary of any registered
// principal. Boundaries only bring a renewal forward; they never refuse.
func (op *soloIntegrityOperation) renewed(now, owner time.Time, policy scopepolicy.Configuration) error {
	op.boundaries = op.boundaries[:0]
	for _, principal := range op.decisions.principals() {
		op.boundaries = append(op.boundaries, policy.PrincipalBoundaries(principal)...)
	}
	expires := op.decisions.earliest(scopepolicy.Horizon(op.boundaries, now))
	if !owner.IsZero() && owner.Before(expires) {
		expires = owner
	}
	if op.hooks != nil && op.hooks.lifetime > 0 && now.Add(op.hooks.lifetime).Before(expires) {
		expires = now.Add(op.hooks.lifetime)
	}
	if !now.Before(expires) {
		return domain.Fail("policy_rejected", "integrity.start authority expired")
	}
	op.admitted, op.expires, op.renew = now, expires, false
	return nil
}

// decisionRegistered brings the current unit and every future admission forward
// when a body first uses another key (or narrows a previously registered key).
// Policy boundaries schedule renewal only; real expiry is classified by readmit.
func (op *soloIntegrityOperation) decisionRegistered(policy scopepolicy.Configuration, now time.Time) error {
	var boundaries []scopepolicy.Boundary
	for _, principal := range op.decisions.principals() {
		boundaries = append(boundaries, policy.PrincipalBoundaries(principal)...)
	}
	return op.narrowExpiry(op.decisions.earliest(scopepolicy.Horizon(boundaries, now)))
}

func (op *soloIntegrityOperation) narrowExpiry(expires time.Time) error {
	if op.expires.IsZero() || expires.Before(op.expires) {
		op.expires = expires
	}
	if op.lease != nil && !op.lease.closed && op.lease.ctx != nil {
		if err := op.lease.narrowExpiry(op.expires); err != nil {
			return err
		}
	}
	if op.writer != nil && !op.writer.closed && op.writer.ctx != nil {
		return op.writer.narrowExpiry(op.expires)
	}
	return nil
}

// readmit obtains fresh decisions after the live owner sample, inside the unit
// transaction. Authority never carries over: every registered key is resolved
// again from this transaction's snapshot. A fresh denial, or a required
// grant, permission or object no longer present, is policy_rejected; a
// changed normalized decision is conflict. With the store unchanged (the
// detector runs in this same unit), equal decisions prove the used authority
// continuous; an unused record changing activity does not matter.
func (op *soloIntegrityOperation) readmit(ctx context.Context) error {
	tx := op.lease.tx
	now := op.clock.now()
	owner := op.owner
	if err := op.prepareOwner(ctx, tx, &owner); err != nil {
		// The caller's own cancellation is returned as it is, never as a
		// refusal of authority.
		if e := soloIntegrityContextError(ctx); e != nil {
			return e
		}
		var typed *domain.Error
		if errors.As(err, &typed) {
			return err
		}
		return errors.Join(domain.Fail("policy_rejected", "integrity.start authority could not be renewed"), err)
	}
	if owner.epoch != op.owner.epoch {
		return soloIntegrityChanged("policy epoch")
	}
	if owner.kind != "local" {
		return sanitationUnavailable()
	}
	op.fresh = owner
	snapshot, _, err := op.store.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	if err = op.decisions.reprove(ctx, tx, snapshot, now); err != nil {
		return err
	}
	return op.renewed(now, owner.expiresAt, snapshot.Policy)
}

func (op *soloIntegrityOperation) observe(ctx context.Context, tx *sql.Tx) (d soloIntegrityDetector, err error) {
	d.adapter = op.adapter
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT data_version FROM pragma_data_version),total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT journal_mode FROM pragma_journal_mode),(SELECT page_count FROM pragma_page_count),(SELECT freelist_count FROM pragma_freelist_count),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata)`).Scan(&d.dataVersion, &d.changes, &d.schema, &d.journal, &d.pages, &d.freelist, &d.epoch, &d.core); err != nil {
		return d, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT type,name,tbl_name,rootpage FROM sqlite_master ORDER BY type,name`)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	h := sha256.New()
	for rows.Next() {
		var kind, name, table string
		var root int64
		if err = rows.Scan(&kind, &name, &table, &root); err != nil {
			return d, err
		}
		_, _ = h.Write([]byte(kind + "\x00" + name + "\x00" + table + "\x00"))
		var b [8]byte
		for i := range b {
			b[i] = byte(root >> (8 * i))
		}
		_, _ = h.Write(b[:])
	}
	if err = rows.Err(); err != nil {
		return d, err
	}
	d.roots = hex.EncodeToString(h.Sum(nil))
	return d, nil
}

func (op *soloIntegrityOperation) detect(ctx context.Context) error {
	d, err := op.observe(ctx, op.lease.tx)
	if err != nil {
		return err
	}
	want := op.base
	want.changes = op.changes
	if d != want {
		switch {
		case d.dataVersion != want.dataVersion:
			return soloIntegrityChanged("another connection committed")
		case d.changes != want.changes:
			return soloIntegrityChanged("unaccounted own change")
		default:
			return soloIntegrityChanged("schema, layout, policy or identity")
		}
	}
	return nil
}

// account verifies, after a zeroing unit, that total_changes moved exactly as
// expected: by the committed row count, or within the one attempted page after
// a rollback. Logical restore never touches these counters.
func (op *soloIntegrityOperation) account(ctx context.Context, committed, attempted int64) error {
	var changes int64
	if err := op.conn.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&changes); err != nil {
		return err
	}
	op.written = 0
	if committed > 0 {
		if changes != op.changes+committed {
			return soloIntegrityChanged("unaccounted own change")
		}
		op.changes = changes
		return nil
	}
	if delta := changes - op.changes; delta < 0 || delta > attempted {
		return soloIntegrityChanged("unaccounted own change")
	}
	op.changes = changes
	return nil
}

func (op *soloIntegrityOperation) close() error {
	if op == nil {
		return nil
	}
	op.closed = true
	var err error
	if op.copy != nil {
		err = op.copy.teardown()
		op.copy = nil
	}
	if op.lease != nil && !op.lease.closed {
		err = errors.Join(err, op.endUnitTransaction(op.lease))
	}
	if op.conn != nil {
		if e := op.conn.Close(); e != nil && !errors.Is(e, sql.ErrConnDone) {
			err = errors.Join(err, e)
		}
		op.conn = nil
	}
	if op.db != nil {
		err = errors.Join(err, op.db.Close())
		op.db = nil
	}
	return err
}

func (op *soloIntegrityOperation) noteFailed(flag *bool) {
	op.failed = append(op.failed, flag)
}

// soloIntegrityLapsed reports an internal-expiry-only result: every leaf of
// err is the typed lapse. A result that also carries any other error is
// definitive and is never restored.
func soloIntegrityLapsed(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *soloIntegrityLapseError:
		return true
	case interface{ Unwrap() []error }:
		found := false
		for _, inner := range e.Unwrap() {
			if inner == nil {
				continue
			}
			if !soloIntegrityLapsed(inner) {
				return false
			}
			found = true
		}
		return found
	case interface{ Unwrap() error }:
		return soloIntegrityLapsed(e.Unwrap())
	}
	return err == errSoloIntegrityLapse
}

// soloIntegrityOnlyDeadline reports a result made only of deadline errors.
func soloIntegrityOnlyDeadline(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case interface{ Unwrap() []error }:
		found := false
		for _, inner := range e.Unwrap() {
			if inner == nil {
				continue
			}
			if !soloIntegrityOnlyDeadline(inner) {
				return false
			}
			found = true
		}
		return found
	}
	return err == context.DeadlineExceeded
}

// final is the one exclusive unit that publishes: the Store's pool connection
// is reserved as the job writer before this unit begins, the store is proven
// unchanged, and the bounded job rows commit before the synchronous receipt.
// The catalog was finalized in an earlier unit; nothing here walks the file.
func (op *soloIntegrityOperation) final(ctx context.Context, cap *soloIntegritySnapshotCapability, name soloIntegrityArtifactName, physical soloIntegritySnapshotReceipt, command string, publish func(context.Context, domain.SoloIntegrityStartReceipt) error) error {
	return op.unit(ctx, soloIntegrityUnitFinal, nil, func(ctx context.Context) error {
		if err := cap.fence(ctx); err != nil {
			return err
		}
		j, err := op.store.beginSoloIntegritySnapshotJob(ctx, cap, name, physical)
		if err != nil {
			return err
		}
		defer j.close()
		job, err := j.start(ctx, command)
		if err != nil {
			return err
		}
		receipt := soloIntegrityDeliveryStartReceipt(job, command, j.admission)
		err = j.commitThen(ctx, func(work context.Context) error { return publish(work, receipt) })
		op.committed = j.admission.Transaction != nil && j.admission.Transaction.committed
		return err
	})
}

// runWorker runs one worker computation on the sealed private artifact while
// this operation renews its authority; see soloIntegrityRenewing.
func (op *soloIntegrityOperation) runWorker(ctx context.Context, job string, run func(context.Context) (SoloIntegrityWorkerResult, uint64, error)) (SoloIntegrityWorkerResult, uint64, error) {
	type page struct {
		result SoloIntegrityWorkerResult
		peak   uint64
	}
	p, err := soloIntegrityRenewing(ctx, op, job, func(ctx context.Context) (page, error) {
		r, peak, e := run(ctx)
		return page{r, peak}, e
	}, nil)
	return p.result, p.peak, err
}

// soloIntegrityRenewing runs a private computation that touches only sealed
// private files while op renews its authority. The timer is armed for the
// remaining decision lifetime measured on the effective clock, and every wake
// recomputes that clock first; a timer delayed by suspend renews at its first
// wake. A passing renewal leaves the computation running; a failing one
// cancels it (a worker is killed and reaped) and discards its result. The
// result is returned only after one more passing renewal.
func soloIntegrityRenewing[T any](ctx context.Context, op *soloIntegrityOperation, job string, run func(context.Context) (T, error), discard func(T) error) (T, error) {
	var zero T
	release := func(value T, err error) (T, error) {
		if discard != nil {
			err = errors.Join(err, discard(value))
		}
		return zero, err
	}
	var bound bool
	var identity [4]string
	renew := func() error {
		op.renew = true
		return op.unit(ctx, soloIntegrityUnitRead, nil, func(ctx context.Context) error {
			var row [4]string
			if err := op.lease.tx.QueryRowContext(ctx, `SELECT j.artifact_id,j.artifact_digest,CAST(j.artifact_bytes AS TEXT),CAST((SELECT coalesce(max(step),0) FROM solo_integrity_steps WHERE job_id=j.job_id) AS TEXT) FROM solo_integrity_jobs j WHERE j.job_id=?`, job).Scan(&row[0], &row[1], &row[2], &row[3]); err != nil {
				return err
			}
			if bound && row != identity {
				return soloIntegrityStoreChanged()
			}
			identity, bound = row, true
			return nil
		})
	}
	if err := renew(); err != nil {
		return zero, err
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		v, e := run(work)
		done <- outcome{v, e}
	}()
	stop := func(err error) (T, error) {
		cancel()
		o := <-done // computation ended (worker reaped) before disposing its value
		return release(o.value, errors.Join(err, o.err))
	}
	for {
		// Take the hint channel before arming, so a release is never missed.
		released := op.store.authority.ExclusiveReleased()
		// Wait for the issued lifetime itself. Subtracting a measured read
		// cost can produce a zero-delay loop even after a passing renewal.
		wait := max(op.clock.until(op.expires), 0)
		timer := time.NewTimer(wait)
		select {
		case o := <-done:
			timer.Stop()
			if o.err != nil {
				return release(o.value, o.err)
			}
			if err := renew(); err != nil {
				return release(o.value, err)
			}
			return o.value, nil
		case <-ctx.Done():
			timer.Stop()
			return stop(soloIntegrityContextError(ctx))
		case <-timer.C:
		case <-released:
			timer.Stop()
		}
		if err := renew(); err != nil {
			return stop(err)
		}
	}
}
