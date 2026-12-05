package store

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloHistoricalReadMemo lets one read-only proof phase answer
// soloHistoricalReadAuthority for a seal whose closure is still the current
// one, and soloPayloadReadAuthority for a payload without sources, without
// resolving the whole policy again. Both functions consult it whenever the
// context carries one together with the phase snapshot of the transaction.
// Without it each atom, event and seal of a report resolved every object of
// the store four times, so the phase grew with the square of the store.
//
// A seal of an older revision, whose closure is no longer the current
// objects, is resolved over its sealed closure alone
// (soloHistoricalClosureSnapshot) once per operation, and keeps a decision of
// that size; with a promotion in the policy it is resolved over the whole
// overlay, as the plain form does.
//
// It needs the phase snapshot (withSoloAuthoritySnapshot) on the same context
// and shares its precondition: no write of any kind through the transaction
// during the phase. It is bound to one loaded generation of that snapshot and
// is emptied when the snapshot is loaded again. It is not for concurrent use,
// and everything it keeps or shares (the phase snapshot, a kept decision, a
// sealed closure) is read and never changed.
//
// Under an integrity operation it must not outlive a re-admission: a kept
// answer registers nothing, which loses no narrowing only while the
// operation's expiry has not been renewed since the first use. Each phase that
// opts in (the atom phase of the report walk, the replay of an integrity job,
// the six content proofs of integrity.start) creates it inside one call, with
// no re-admission inside, so it cannot.
//
// What it keeps, and why that equals a fresh answer:
//
//   - A decision of the current snapshot, per operation. Resolve reads time only
//     through the activity of the principal's grants and promotions
//     (scopepolicy.PrincipalBoundaries), so until the next such boundary a
//     decision resolved now from the same snapshot is NormalizedEqual to the
//     kept one. The kept one is used only before that boundary and before its
//     own expiry; after either it is resolved again.
//   - That a sealed closure equal to the current objects, object for object,
//     makes the historical snapshot the current snapshot: it then has the
//     current decision.
//   - The result of one whole call, under the same time limits.
//   - The answer for a payload without sources, per caller, operations and
//     mode, under the same time limits. Such a payload names no object, so
//     there is no erasure barrier to ask again.
//
// The same calls are admitted and refused, with the same refusal. A kept
// expiry is the one of the instant the answer was made: never later than a
// fresh one. Under an integrity operation the first use of a decision already
// narrowed the operation to it.
//
// The live checks stay: every use rechecks the policy epoch, the configuration
// revision and the restore barrier (through the snapshot), and the erasure
// barrier of every object of the closure. Under an integrity operation every
// key is still registered. A key whose closure is the current one is
// registered as sharing the current key's decision, without a copy of its
// own; a re-admission resolves the current key afresh and, for each sharing
// key, proves again that its closure is still the current one, resolving it
// on its own if it is not. Every other key is resolved afresh as before.
type soloHistoricalReadMemo struct {
	entry     *soloAuthoritySnapshotEntry
	decisions map[soloIntegrityDecisionKey]*soloMemoDecision
	reads     map[soloIntegrityDecisionKey]soloMemoRead
	// payloads keeps the answer of soloPayloadReadAuthority for a payload
	// without sources, which depends on nothing but the caller, the time and
	// the policy of the phase snapshot.
	payloads map[soloIntegrityDecisionKey]soloMemoRead
}

// soloMemoDecision is one resolution of the current snapshot, good for
// instants in [decision.IssuedAt, until).
type soloMemoDecision struct {
	decision scopepolicy.Decision
	until    time.Time
}

// soloMemoRead is one admitted call: its sealed closure, the expiry it
// returned and the interval [from, until) in which it stands.
type soloMemoRead struct {
	objects             []scopepolicy.Object
	expiry, from, until time.Time
}

type soloHistoricalReadMemoKey struct{}

// Opt in only together with withSoloAuthoritySnapshot, for the same phase.
func withSoloHistoricalReadMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, soloHistoricalReadMemoKey{}, &soloHistoricalReadMemo{})
}

// soloHistoricalReadMemoFor returns the memo for this store and transaction,
// bound to the live generation of the phase snapshot, or nil when the context
// carries no memo or no snapshot of this transaction.
func soloHistoricalReadMemoFor(ctx context.Context, s *Store, tx *sql.Tx) (*soloHistoricalReadMemo, error) {
	memo, _ := ctx.Value(soloHistoricalReadMemoKey{}).(*soloHistoricalReadMemo)
	if memo == nil {
		return nil, nil
	}
	cache, ok := ctx.Value(soloAuthoritySnapshotKey{}).(*soloAuthoritySnapshots)
	if !ok || cache.store != s || cache.tx != tx {
		return nil, nil
	}
	entry, err := cache.shared(ctx, false, func() (scopepolicy.Snapshot, int64, error) {
		return s.readAuthorizationSnapshotMode(ctx, tx, nil, false)
	})
	if err != nil {
		return nil, err
	}
	if memo.entry != entry {
		*memo = soloHistoricalReadMemo{entry: entry, decisions: map[soloIntegrityDecisionKey]*soloMemoDecision{}, reads: map[soloIntegrityDecisionKey]soloMemoRead{}, payloads: map[soloIntegrityDecisionKey]soloMemoRead{}}
	}
	return memo, nil
}

// The memoized form of soloPayloadReadAuthority for a payload without
// sources and without an erasure barrier. Such a payload names no object: its
// authority is the caller's project authority over the whole current
// snapshot, the same for every such payload of the phase. The first call runs
// the plain form, which registers its decisions; a later call inside the same
// activity interval of the principal's grants gets that answer. Every call
// still rechecks the policy epoch, the configuration revision and the restore
// barrier through the phase snapshot.
//
// sources is the caller's empty list, passed on as it is. The plain form names
// its registered decision after it, and nil and empty are different names, so
// each has its own kept answer: a kept answer never stands for a decision key
// that was not registered.
func (s *Store) soloSourcelessPayloadAuthorityMemo(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, memo *soloHistoricalReadMemo, sources []soloRetainedSource, operations []string) (time.Time, error) {
	variant, err := soloVariantPayload(s, sources, false)
	if err != nil {
		return time.Time{}, err
	}
	key := soloDecisionKey(owner.principal, &owner.selector, strings.Join(operations, "\x00"), owner.kind == "client", variant.name)
	now := soloAuthorityNow(ctx)
	if held, ok := memo.payloads[key]; ok {
		if !now.Before(held.from) && now.Before(held.until) {
			return held.expiry, authorizationContextError(ctx)
		}
		delete(memo.payloads, key)
	}
	expiry, err := s.soloPayloadReadAuthorityPlain(ctx, tx, owner, sources, false, operations)
	if err != nil {
		return expiry, err
	}
	// The interval starts at the instant read before the plain form read its
	// own, so its end is no later than the plain form's decisions allow.
	horizon := scopepolicy.Horizon(memo.entry.snapshot.Policy.PrincipalBoundaries(owner.principal), now)
	memo.payloads[key] = soloMemoRead{expiry: expiry, from: now, until: soloEarlier(horizon, expiry)}
	return expiry, nil
}

func soloEarlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// The memoized form of soloHistoricalReadAuthority. Every refusal the plain
// form gives, this gives, in the same order.
func (s *Store) soloHistoricalReadAuthorityMemo(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, a soloHistoricalAuthority, memo *soloHistoricalReadMemo, operations ...string) (time.Time, error) {
	// Shared with the phase: read, never changed.
	current := memo.entry.snapshot
	if a.Core != current.CoreID {
		return time.Time{}, domain.Fail("integrity_failure", "historical authority core differs")
	}
	projectOnly := owner.kind == "client"
	variant := soloVariantHistorical(s, a)
	if len(operations) == 0 {
		operations = []string{"get", "history"}
	}
	readKey := soloDecisionKey(owner.principal, &owner.selector, strings.Join(operations, "\x00"), projectOnly, variant.name)
	now := soloAuthorityNow(ctx)
	if held, ok := memo.reads[readKey]; ok {
		if !now.Before(held.from) && now.Before(held.until) && reflect.DeepEqual(held.objects, a.Objects) {
			for _, o := range a.Objects {
				if err := erasureIdentityAvailable(ctx, tx, "atom", o.ID); err != nil {
					return time.Time{}, err
				}
			}
			if !soloAuthorityNow(ctx).Before(held.expiry) {
				return time.Time{}, context.DeadlineExceeded
			}
			return held.expiry, authorizationContextError(ctx)
		}
		delete(memo.reads, readKey)
	}
	// A sealed closure equal to the current objects leaves the overlay equal to
	// the current snapshot; the closure requirement is then checked on it.
	identical, err := soloHistoricalCurrent(current, a)
	if err != nil {
		return time.Time{}, err
	}
	// A closure that is not the current one is resolved over the sealed
	// objects alone, which is what its permissions depend on, unless the policy
	// has a promotion: then the whole overlay is resolved, as the plain form
	// does, because a promotion used by an object outside the closure narrows
	// the overlay's expiry.
	historical, closure := current, variant
	if !identical {
		if len(current.Policy.Promotions) == 0 {
			closure = soloVariantHistoricalClosure(s, a)
			historical, err = soloHistoricalClosureSnapshot(current, a)
		} else {
			historical, err = soloHistoricalSnapshot(current, a)
		}
		if err != nil {
			return time.Time{}, err
		}
	}
	now = soloAuthorityNow(ctx)
	for _, operation := range operations {
		if operation != "get" && operation != "history" {
			return time.Time{}, domain.Invalid("invalid historical read operation")
		}
	}
	required := make([]string, 0, len(a.Objects))
	for _, o := range a.Objects {
		required = append(required, o.ID)
	}
	registry := soloIntegrityDecisionsFrom(ctx)
	var boundaries []scopepolicy.Boundary
	bounded := false
	horizon := func() time.Time {
		if !bounded {
			boundaries, bounded = current.Policy.PrincipalBoundaries(owner.principal), true
		}
		return scopepolicy.Horizon(boundaries, now)
	}
	currentKey := func(operation string) soloIntegrityDecisionKey {
		return soloDecisionKey(owner.principal, &owner.selector, operation, projectOnly, soloVariantCurrent.name)
	}
	var expiry, until time.Time
	// The erasure barrier of one object is one read of this transaction; within
	// one call it is asked once, not once per snapshot and operation.
	available := make(map[string]bool, len(a.Objects))
	for i, snapshot := range []scopepolicy.Snapshot{current, historical} {
		for _, operation := range operations {
			var d scopepolicy.Decision
			switch {
			case i == 0:
				key := currentKey(operation)
				held := memo.decisions[key]
				if held == nil || now.Before(held.decision.IssuedAt) || !now.Before(held.until) {
					fresh, err := soloResolveMode(current, owner.principal, &owner.selector, operation, now, projectOnly)
					if err != nil {
						return time.Time{}, err
					}
					held = &soloMemoDecision{decision: fresh, until: soloEarlier(horizon(), fresh.ExpiresAt)}
					memo.decisions[key] = held
				}
				if registry != nil {
					entry := soloIntegrityDecisionEntry{decision: held.decision, rebuild: soloVariantCurrent.rebuild, require: slices.Clone(required), origin: held}
					if err := registry.register(key, entry, current.Policy, now); err != nil {
						return time.Time{}, err
					}
				}
				d, until = held.decision, soloEarlier(until, held.until)
			case identical:
				// Set by the current pass of this same call, at this same now.
				held := memo.decisions[currentKey(operation)]
				if held == nil {
					return time.Time{}, sanitationUnavailable()
				}
				if registry != nil {
					// The key shares the current key's registered decision
					// instead of keeping a copy of it for every seal.
					shared := currentKey(operation)
					entry := soloIntegrityDecisionEntry{rebuild: variant.rebuild, require: slices.Clone(required), shared: &shared, identical: soloHistoricalIdentical(s, a)}
					if err := registry.register(soloDecisionKey(owner.principal, &owner.selector, operation, projectOnly, variant.name), entry, snapshot.Policy, now); err != nil {
						return time.Time{}, err
					}
				}
				d = held.decision
			default:
				var err error
				if d, err = soloResolve(ctx, snapshot, closure, owner.principal, &owner.selector, operation, now, projectOnly, required...); err != nil {
					return time.Time{}, err
				}
				until = soloEarlier(until, soloEarlier(horizon(), d.ExpiresAt))
			}
			for _, o := range a.Objects {
				object, ok := snapshot.Objects[o.ID]
				if !ok || !episodePermitted(snapshot, d, object) {
					return time.Time{}, erasureNotFound()
				}
				if available[o.ID] {
					continue
				}
				if err := erasureIdentityAvailable(ctx, tx, "atom", o.ID); err != nil {
					return time.Time{}, err
				}
				available[o.ID] = true
			}
			if expiry.IsZero() || d.ExpiresAt.Before(expiry) {
				expiry = d.ExpiresAt
			}
		}
	}
	if !soloAuthorityNow(ctx).Before(expiry) {
		return time.Time{}, context.DeadlineExceeded
	}
	err = authorizationContextError(ctx)
	if err == nil {
		// a was decoded from its sealed row for this call and is never changed.
		memo.reads[readKey] = soloMemoRead{objects: a.Objects, expiry: expiry, from: now, until: soloEarlier(until, expiry)}
	}
	return expiry, err
}
