package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

// A cutoff grants only reads in the operation's own read units, after its
// sanitation zeroed and checked every unused range. Contributor GET/HISTORY and
// complete copy coverage remain separate proofs.
type soloSanitationReadCutoff struct {
	op    *soloIntegrityOperation
	cap   *soloSanitationCapability
	lease *leaseTransaction
}

// A fresh metadata observation for an immediate caller in the same unit
// transaction. It carries no authority and is never retained on a cursor.
type soloSanitationReadGeneration struct {
	changes, cookie, epoch int64
	core                   string
}

// One live owner observation shared only by the nested metadata Finalize
// fences of ONE synchronous catalog fence. The first fence that receives an
// empty witness performs the full owner callback and binds it to this exact
// cutoff, capability, lease and SQL transaction; later fences in the same block
// reuse only that owner value and still run every generation, session, lease,
// expiry and cancellation check. The catalog creates it on its own stack,
// closes it before returning and never stores, returns or passes it to a Step.
type soloReadOwnerWitness struct {
	cut     *soloSanitationReadCutoff
	cap     *soloSanitationCapability
	lease   *leaseTransaction
	tx      *sql.Tx
	current soloIntakeAdmission
	live    bool
	closed  bool
}

func (w *soloReadOwnerWitness) close() {
	if w != nil {
		w.closed = true
		w.current = soloIntakeAdmission{}
	}
}

func (c *soloSanitationReadCutoff) fence(ctx context.Context) error {
	return c.observeGeneration(ctx, nil)
}

func (c *soloSanitationReadCutoff) observeGeneration(ctx context.Context, observed *soloSanitationReadGeneration) error {
	return c.observeGenerationWith(ctx, observed, nil)
}

// With a nil witness this is the full fence: live owner callback, exact
// session binding and the unit's view of the fixed generation.
func (c *soloSanitationReadCutoff) observeGenerationWith(ctx context.Context, observed *soloSanitationReadGeneration, w *soloReadOwnerWitness) error {
	if c == nil || c.cap == nil || !c.cap.committed {
		return sanitationUnavailable()
	}
	return c.observe(ctx, observed, w)
}

// observe is the read-unit fence. Before the cutoff is issued it guards only
// the sanitation inventory and zero check, which read opaque unused bytes.
func (c *soloSanitationReadCutoff) observe(ctx context.Context, observed *soloSanitationReadGeneration, w *soloReadOwnerWitness) error {
	if c == nil || c.op == nil || c.cap == nil || c.lease == nil {
		return sanitationUnavailable()
	}
	op, g, cap := c.op, c.lease, c.cap
	if op.closed || g != op.lease || g.closed || g.tx == nil || g.ctx == nil || g.slot == nil || g.sanitationCutoff != c || op.purpose != soloIntegrityPurposeRead || g.parent.Value(leaseReadKey{}) == nil || cap.current == nil || cap.op != op {
		return sanitationUnavailable()
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if err := g.check(); err != nil {
		return err
	}
	// A closed witness, or one bound to another cutoff, capability, lease or
	// transaction, never falls back to a fresh callback: it is refused.
	if w != nil && (w.closed || w.live && (w.cut != c || w.cap != cap || w.lease != g || w.tx != g.tx || g.tx == nil)) {
		return sanitationUnavailable()
	}
	scalars := func(q string, args ...any) (bool, error) {
		var changes, cookie, epoch int64
		var core string
		var only int
		var bound bool
		dest := []any{&changes, &cookie, &epoch, &core, &only}
		if len(args) > 0 {
			dest = append([]any{&bound}, dest...)
		}
		if err := g.tx.QueryRowContext(ctx, q, args...).Scan(dest...); err != nil {
			return false, err
		}
		if changes != op.changes || cookie != op.base.schema || epoch != op.base.epoch || core != op.base.core || core != op.store.identity || only != 1 {
			return false, domain.Fail("conflict", "sanitation read generation changed")
		}
		if observed != nil {
			*observed = soloSanitationReadGeneration{changes: changes, cookie: cookie, epoch: epoch, core: core}
		}
		return bound, nil
	}
	if _, err := scalars(`SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata),(SELECT query_only FROM pragma_query_only)`); err != nil {
		return err
	}
	var current soloIntakeAdmission
	var err error
	if w != nil && w.live {
		current = w.current
	} else if current, err = cap.current(ctx); err != nil {
		return err
	}
	if !cap.matches(current) {
		return sanitationUnavailable()
	}
	// Both metadata reads follow the live owner callback, with no intervening
	// callback or content read, in this unit's transaction.
	bound, err := scalars(`SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?),total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata),(SELECT query_only FROM pragma_query_only)`, cap.owner.id, op.base.core, current.principal, current.binding, current.selector.CurrentProject)
	if err != nil {
		return err
	}
	if !bound {
		return sanitationUnavailable()
	}
	if err = soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if err = g.check(); err != nil {
		return err
	}
	// Bind the witness only after a complete full fence has succeeded.
	if w != nil && !w.live {
		*w = soloReadOwnerWitness{cut: c, cap: cap, lease: g, tx: g.tx, current: current, live: true}
	}
	return nil
}
