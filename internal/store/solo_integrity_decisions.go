package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloIntegrityDecisions registers every decision key an integrity operation
// has used (spec R1). Each re-admission re-resolves all of them inside the
// operation's own unit transaction, rebuilding each key's snapshot variant
// from its immutable descriptor. Boundary sets only schedule renewals and
// never stand in for that proof.
type soloIntegrityDecisions struct {
	entries map[soloIntegrityDecisionKey]*soloIntegrityDecisionEntry
	order   []soloIntegrityDecisionKey
	// changed narrows the operation and its already armed leases immediately.
	changed func(scopepolicy.Configuration, time.Time) error
}

// soloIntegrityDecisionKey identifies one resolution: the principal, the
// canonical selector, the operation, the resolve mode and the snapshot
// variant the decision was evaluated against.
type soloIntegrityDecisionKey struct {
	principal, project, related, consumer, task, session string
	operation                                            string
	projectOnly                                          bool
	variant                                              string
}

type soloIntegrityDecisionEntry struct {
	decision scopepolicy.Decision
	rebuild  soloDecisionRebuild
	// require lists objects whose permission the call site checked with
	// episodePermitted against the variant snapshot.
	require []string
	// origin is set only by a phase memo (soloHistoricalReadMemo). It names the
	// one memoized resolution that is this entry's decision or has passed
	// soloDecisionContinuity against it. A registration presenting the same
	// origin presents that same decision again, so the comparison is not
	// repeated. That is sound only because the memo presents an origin while
	// no activity boundary of the principal has passed since it was resolved:
	// the comparison reads the time through the activity of the same grants. A
	// re-admission clears it: nothing is carried across one.
	origin *soloMemoDecision
	// shared, when set, is the key of another entry whose decision is this
	// entry's decision: the variant's snapshot was that entry's snapshot,
	// object for object, so it resolved to the same decision, and this entry
	// keeps no copy of it. A decision holds one permission for every object
	// of the store; a copy for every sealed row made a start's memory grow
	// with the square of the store. Only the phase memo sets it, for a seal
	// whose closure is the current one, naming the current key it has just
	// registered. The shared key is always the current variant of this same
	// key: the same principal, selector, operation and mode. register refuses
	// anything else, because a re-admission checks a sharing entry against
	// the current snapshot and that key's fresh decision.
	shared *soloIntegrityDecisionKey
	// identical reports, at a re-admission, whether the variant's snapshot is
	// still the current snapshot. Where the rebuild would refuse a variant
	// that is identical, it refuses the same way; where it answers false the
	// rebuild runs and gives its own refusals. Set together with shared.
	identical func(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot) (bool, error)
}

// held is the decision an entry stands for: its own, or the one it shares.
func (r *soloIntegrityDecisions) held(e *soloIntegrityDecisionEntry) scopepolicy.Decision {
	if e.shared != nil {
		if target := r.entries[*e.shared]; target != nil {
			return target.decision
		}
	}
	return e.decision
}

// soloDecisionRebuild reconstructs a variant snapshot in the unit
// transaction. current is that transaction's authorization snapshot.
type soloDecisionRebuild func(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot) (scopepolicy.Snapshot, error)

// soloDecisionVariant names a snapshot variant and how to rebuild it.
type soloDecisionVariant struct {
	name    string
	rebuild soloDecisionRebuild
}

// The authorization snapshot of the unit transaction, with or without its
// objects.
var (
	soloVariantCurrent = soloDecisionVariant{name: "current", rebuild: func(_ context.Context, _ *sql.Tx, current scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		return current, nil
	}}
	soloVariantRoot = soloDecisionVariant{name: "root", rebuild: func(_ context.Context, _ *sql.Tx, current scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		root := current
		root.Objects = map[string]scopepolicy.Object{}
		return root, nil
	}}
)

// soloVariantCapture is a composite snapshot a call site assembled itself
// (episode roots, erasure seeds). Its registration keeps a copy of exactly
// that snapshot; re-resolution evaluates it at the fresh time. The rows it was
// built from are the operation's fixed baseline, which every unit's detector
// proves unchanged, so the copy is the snapshot a rebuild would produce.
var soloVariantCapture = soloDecisionVariant{name: "captured"}

func soloCapturedVariant(snapshot scopepolicy.Snapshot) (soloDecisionVariant, error) {
	kept := snapshot
	kept.Objects = maps.Clone(snapshot.Objects)
	kept.Scopes = maps.Clone(snapshot.Scopes)
	raw, err := json.Marshal(struct {
		Core    string
		Epoch   int64
		Scopes  map[string]bool
		Policy  scopepolicy.Configuration
		Objects map[string]scopepolicy.Object
	}{kept.CoreID, kept.Epoch, kept.Scopes, kept.Policy, kept.Objects})
	if err != nil {
		return soloDecisionVariant{}, sanitationUnavailable()
	}
	sum := sha256.Sum256(raw)
	return soloDecisionVariant{name: "captured\x00" + hex.EncodeToString(sum[:]), rebuild: func(context.Context, *sql.Tx, scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		return kept, nil
	}}, nil
}

// soloVariantErasure is the erasure authority snapshot of the unit transaction.
func soloVariantErasure(s *Store) soloDecisionVariant {
	return soloDecisionVariant{name: "erasure", rebuild: func(ctx context.Context, tx *sql.Tx, _ scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
		return snapshot, err
	}}
}

// soloVariantProvenance is provenanceSnapshot for one provenance object.
func soloVariantProvenance(s *Store, id, scopes string) soloDecisionVariant {
	return soloDecisionVariant{name: "provenance\x00" + id + "\x00" + scopes, rebuild: func(ctx context.Context, tx *sql.Tx, _ scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		return s.provenanceSnapshot(ctx, tx, id, scopes)
	}}
}

// soloVariantProvenanceBase is provenanceBaseSnapshot without objects.
func soloVariantProvenanceBase(s *Store) soloDecisionVariant {
	return soloDecisionVariant{name: "provenance-base", rebuild: func(ctx context.Context, tx *sql.Tx, _ scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		base, err := s.provenanceBaseSnapshot(ctx, tx)
		if err != nil {
			return base, err
		}
		base.Objects = map[string]scopepolicy.Object{}
		return base, nil
	}}
}

// soloVariantHistorical is the current snapshot with the sealed closure of
// one historical authority row substituted. The rebuild reloads that
// immutable row by its descriptor and requires the same closure.
func soloVariantHistorical(s *Store, a soloHistoricalAuthority) soloDecisionVariant {
	name := "historical\x00" + a.Kind + "\x00" + a.Image + "\x00" + a.Atom + "\x00" + strconv.FormatInt(a.Revision, 10)
	objects := slices.Clone(a.Objects)
	return soloDecisionVariant{name: name, rebuild: func(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		fresh, err := s.soloHistoricalAuthority(ctx, tx, a.Kind, a.Image, a.Atom, a.Revision)
		if err != nil {
			return scopepolicy.Snapshot{}, err
		}
		if !reflect.DeepEqual(fresh.Objects, objects) {
			return scopepolicy.Snapshot{}, soloIntegrityChanged("historical authority")
		}
		return soloHistoricalSnapshot(current, fresh)
	}}
}

// soloHistoricalIdentical reports whether the sealed closure of one historical
// authority row is, object for object, what the current snapshot holds, so
// that the historical variant is the current snapshot. It reloads the
// immutable row as the variant's rebuild does, with the same refusals; when
// some object differs it answers false and leaves the rest to the rebuild.
func soloHistoricalIdentical(s *Store, a soloHistoricalAuthority) func(context.Context, *sql.Tx, scopepolicy.Snapshot) (bool, error) {
	objects := slices.Clone(a.Objects)
	return func(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot) (bool, error) {
		fresh, err := s.soloHistoricalAuthority(ctx, tx, a.Kind, a.Image, a.Atom, a.Revision)
		if err != nil {
			return false, err
		}
		if !reflect.DeepEqual(fresh.Objects, objects) {
			return false, soloIntegrityChanged("historical authority")
		}
		return soloHistoricalCurrent(current, fresh)
	}
}

// soloHistoricalCurrent is the same question for a closure already in hand:
// false when some sealed object differs from the current one, a refusal when
// the objects agree but the closure is not the sealed one.
func soloHistoricalCurrent(current scopepolicy.Snapshot, a soloHistoricalAuthority) (bool, error) {
	for _, o := range a.Objects {
		if held, ok := current.Objects[o.ID]; !ok || !reflect.DeepEqual(held, o) {
			return false, nil
		}
	}
	closed, err := current.GraphObjectBasis(a.Atom)
	if err != nil || !reflect.DeepEqual(closed, a.Objects) {
		return false, domain.Fail("integrity_failure", "historical authority closure differs")
	}
	return true, nil
}

// soloVariantHistoricalClosure is the sealed closure of one historical
// authority row under the current policy, with no other object: what
// soloHistoricalClosureSnapshot builds. The rebuild reloads the immutable row
// and requires the same closure.
func soloVariantHistoricalClosure(s *Store, a soloHistoricalAuthority) soloDecisionVariant {
	name := "historical-closure\x00" + a.Kind + "\x00" + a.Image + "\x00" + a.Atom + "\x00" + strconv.FormatInt(a.Revision, 10)
	objects := slices.Clone(a.Objects)
	return soloDecisionVariant{name: name, rebuild: func(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		fresh, err := s.soloHistoricalAuthority(ctx, tx, a.Kind, a.Image, a.Atom, a.Revision)
		if err != nil {
			return scopepolicy.Snapshot{}, err
		}
		if !reflect.DeepEqual(fresh.Objects, objects) {
			return scopepolicy.Snapshot{}, soloIntegrityChanged("historical authority")
		}
		return soloHistoricalClosureSnapshot(current, fresh)
	}}
}

// soloHistoricalClosureSnapshot is the current policy over the sealed closure
// alone, and checks that the closure is exactly the sealed one.
//
// The permission of an object depends on that object, on the objects its
// guard names as sources and endpoints, in turn and to any depth, and on the
// policy; the sealed closure is closed under sources and endpoints. Resolving
// this snapshot therefore gives every object of the closure the permission it
// has in soloHistoricalSnapshot's overlay, without evaluating every other
// object of the store.
//
// The decision holds no permission for an object outside the closure, which
// no caller reads. Its expiry is not narrowed by a promotion that only an
// object outside the closure would use, so a caller must have no promotion in
// the policy: the phase memo checks that when it registers the key. A
// re-admission resolves the key over this snapshot whatever the policy has
// become; the current key, resolved at the same re-admission over every
// object, carries a promotion that has appeared since.
func soloHistoricalClosureSnapshot(current scopepolicy.Snapshot, a soloHistoricalAuthority) (scopepolicy.Snapshot, error) {
	closure := current
	closure.Objects = make(map[string]scopepolicy.Object, len(a.Objects))
	for _, o := range a.Objects {
		closure.Objects[o.ID] = o
	}
	closed, err := closure.GraphObjectBasis(a.Atom)
	if err != nil || !reflect.DeepEqual(closed, a.Objects) {
		return scopepolicy.Snapshot{}, domain.Fail("integrity_failure", "historical authority closure differs")
	}
	return closure, nil
}

// soloHistoricalSnapshot overlays a historical closure on a current snapshot
// and checks that the closure is exactly the sealed one.
func soloHistoricalSnapshot(current scopepolicy.Snapshot, a soloHistoricalAuthority) (scopepolicy.Snapshot, error) {
	historical := current
	historical.Objects = make(map[string]scopepolicy.Object, len(current.Objects)+len(a.Objects))
	for id, o := range current.Objects {
		historical.Objects[id] = o
	}
	for _, o := range a.Objects {
		historical.Objects[o.ID] = o
	}
	closed, err := historical.GraphObjectBasis(a.Atom)
	if err != nil || !reflect.DeepEqual(closed, a.Objects) {
		return scopepolicy.Snapshot{}, domain.Fail("integrity_failure", "historical authority closure differs")
	}
	return historical, nil
}

type soloIntegrityDecisionsKey struct{}

func withSoloIntegrityDecisions(ctx context.Context, d *soloIntegrityDecisions) context.Context {
	return context.WithValue(ctx, soloIntegrityDecisionsKey{}, d)
}

func soloIntegrityDecisionsFrom(ctx context.Context) *soloIntegrityDecisions {
	d, _ := ctx.Value(soloIntegrityDecisionsKey{}).(*soloIntegrityDecisions)
	return d
}

func newSoloIntegrityDecisions() *soloIntegrityDecisions {
	return &soloIntegrityDecisions{entries: map[soloIntegrityDecisionKey]*soloIntegrityDecisionEntry{}}
}

func soloDecisionKey(principal string, selector *scopepolicy.Selector, operation string, projectOnly bool, variant string) soloIntegrityDecisionKey {
	k := soloIntegrityDecisionKey{principal: principal, operation: operation, projectOnly: projectOnly, variant: variant}
	if selector != nil {
		related := slices.Clone(selector.RelatedScopes)
		slices.Sort(related)
		k.project, k.related, k.consumer, k.task, k.session = selector.CurrentProject, strings.Join(related, "\x00"), selector.Consumer, selector.TaskID, selector.SessionID
	}
	return k
}

// selector rebuilds the canonical selector. Related scopes compare as a set:
// the policy evaluates them as one.
func (k soloIntegrityDecisionKey) selector() *scopepolicy.Selector {
	s := &scopepolicy.Selector{CurrentProject: k.project, Consumer: k.consumer, TaskID: k.task, SessionID: k.session}
	if k.related != "" {
		s.RelatedScopes = strings.Split(k.related, "\x00")
	}
	return s
}

// soloResolveSeam lets a test count policy resolutions and the number of
// objects each one evaluated. It is nil outside tests.
var soloResolveSeam func(objects int)

func soloResolveMode(snapshot scopepolicy.Snapshot, principal string, selector *scopepolicy.Selector, operation string, now time.Time, projectOnly bool) (scopepolicy.Decision, error) {
	if soloResolveSeam != nil {
		soloResolveSeam(len(snapshot.Objects))
	}
	if projectOnly {
		return snapshot.ResolveProjectOnly(principal, selector, operation, now)
	}
	return snapshot.Resolve(principal, selector, operation, now)
}

// soloResolve is the one resolution entry of the integrity paths. Outside an
// integrity operation it only resolves. Inside one, a successful resolution
// registers its key with the variant's rebuild; a key resolved again must
// yield the same normalized decision, otherwise the authority changed under
// the operation. require names objects the caller checks with
// episodePermitted against snapshot.
func soloResolve(ctx context.Context, snapshot scopepolicy.Snapshot, variant soloDecisionVariant, principal string, selector *scopepolicy.Selector, operation string, now time.Time, projectOnly bool, require ...string) (scopepolicy.Decision, error) {
	d, err := soloResolveMode(snapshot, principal, selector, operation, now, projectOnly)
	if err != nil {
		return d, err
	}
	if r := soloIntegrityDecisionsFrom(ctx); r != nil {
		if variant.rebuild == nil {
			if variant, err = soloCapturedVariant(snapshot); err != nil {
				return scopepolicy.Decision{}, err
			}
		}
		entry := soloIntegrityDecisionEntry{decision: d, rebuild: variant.rebuild, require: slices.Clone(require)}
		if err = r.register(soloDecisionKey(principal, selector, operation, projectOnly, variant.name), entry, snapshot.Policy, now); err != nil {
			return scopepolicy.Decision{}, err
		}
	}
	return d, nil
}

func (r *soloIntegrityDecisions) register(k soloIntegrityDecisionKey, e soloIntegrityDecisionEntry, policy scopepolicy.Configuration, now time.Time) error {
	if e.shared != nil {
		// Only the current variant of this very key may be shared, and it must
		// be registered with a decision of its own. A key first registered
		// here is appended after it; a key registered earlier keeps its own
		// decision (below) and so never depends on the order.
		current := k
		current.variant = soloVariantCurrent.name
		target := r.entries[*e.shared]
		if target == nil || target.shared != nil || e.identical == nil || *e.shared != current || k == current {
			return sanitationUnavailable()
		}
		e.decision, e.origin = target.decision, nil
	}
	if prior := r.entries[k]; prior != nil {
		if e.shared != nil && prior.shared != nil && *e.shared == *prior.shared {
			// Both stand for the same registered decision: nothing to compare.
		} else if e.origin == nil || e.origin != prior.origin {
			if err := soloDecisionContinuity(r.held(prior), e.decision, policy, now); err != nil {
				return err
			}
			prior.origin = e.origin
		}
		for _, id := range e.require {
			if !slices.Contains(prior.require, id) {
				prior.require = append(prior.require, id)
			}
		}
		// An entry that shares a decision keeps sharing it unless a decision
		// of its own that expires earlier is registered for it (below): the
		// shared entry carries the earliest expiry of the shared decision. An
		// entry with a decision of its own takes an earlier one, as before.
		if prior.shared == nil && e.shared == nil && e.decision.ExpiresAt.Before(prior.decision.ExpiresAt) {
			prior.decision = e.decision
		}
		if prior.shared != nil && e.shared == nil {
			if target := r.entries[*prior.shared]; target != nil && e.decision.ExpiresAt.Before(target.decision.ExpiresAt) {
				// The same normalized decision, issued so that it expires
				// earlier: the entry takes it for its own.
				prior.decision, prior.shared, prior.identical, prior.origin = e.decision, nil, nil, e.origin
			}
		}
		if r.changed != nil {
			return r.changed(policy, now)
		}
		return nil
	}
	if e.shared != nil {
		// Kept without the decision: held() reads it from the shared entry.
		e.decision = scopepolicy.Decision{}
	}
	r.entries[k] = &e
	r.order = append(r.order, k)
	if r.changed != nil {
		return r.changed(policy, now)
	}
	return nil
}

func (r *soloIntegrityDecisions) principals() []string {
	var out []string
	for _, k := range r.order {
		if !slices.Contains(out, k.principal) {
			out = append(out, k.principal)
		}
	}
	return out
}

// earliest is the earliest expiry of any registered decision.
func (r *soloIntegrityDecisions) earliest(expires time.Time) time.Time {
	for _, k := range r.order {
		// A sharing entry has the expiry of the entry it shares, counted there.
		if e := r.entries[k]; e.shared == nil && e.decision.ExpiresAt.Before(expires) {
			expires = e.decision.ExpiresAt
		}
	}
	return expires
}

func soloAuthorityLost() error {
	return domain.Fail("policy_rejected", "integrity.start authority expired or was revoked")
}

// reprove re-resolves every registered key at now in tx. A fresh failure, or
// a required grant, permission or object no longer present, is
// policy_rejected; a changed normalized decision is conflict. Only when every
// key passes does each entry take its fresh decision.
//
// An entry that shares another entry's decision is not resolved again while
// its variant is still that entry's snapshot: the shared key precedes it in
// the order, has just been resolved and compared, and resolving the same
// snapshot again would give that decision. Its rebuild's refusals and its
// required permissions are still checked. An entry whose variant is no longer
// that snapshot is resolved on its own and keeps the result.
func (r *soloIntegrityDecisions) reprove(ctx context.Context, tx *sql.Tx, current scopepolicy.Snapshot, now time.Time) error {
	fresh := make([]scopepolicy.Decision, len(r.order))
	position := make(map[soloIntegrityDecisionKey]int, len(r.order))
	sharing := make([]bool, len(r.order))
	for i, k := range r.order {
		e := r.entries[k]
		position[k] = i
		if e.shared != nil {
			at, ok := position[*e.shared]
			if !ok || sharing[at] || e.identical == nil {
				return sanitationUnavailable()
			}
			same, err := e.identical(ctx, tx, current)
			if err != nil {
				return err
			}
			if same {
				for _, id := range e.require {
					object, ok := current.Objects[id]
					if !ok || !episodePermitted(current, fresh[at], object) {
						return soloAuthorityLost()
					}
				}
				sharing[i] = true
				continue
			}
		}
		snapshot, err := e.rebuild(ctx, tx, current)
		if err != nil {
			return err
		}
		d, err := soloResolveMode(snapshot, k.principal, k.selector(), k.operation, now, k.projectOnly)
		if err != nil {
			var typed *domain.Error
			if errors.As(err, &typed) && typed.Code == "policy_rejected" {
				return err
			}
			return errors.Join(soloAuthorityLost(), err)
		}
		for _, id := range e.require {
			object, ok := snapshot.Objects[id]
			if !ok || !episodePermitted(snapshot, d, object) {
				return soloAuthorityLost()
			}
		}
		if err = soloDecisionContinuity(r.held(e), d, snapshot.Policy, now); err != nil {
			return err
		}
		fresh[i] = d
	}
	for i, k := range r.order {
		e := r.entries[k]
		if sharing[i] {
			continue
		}
		e.decision, e.origin, e.shared, e.identical = fresh[i], nil, nil, nil
	}
	return nil
}

// soloDecisionContinuity classifies a fresh decision against the previous one
// for the same key (spec R1). A used grant, permission or permission witness
// (including a promotion's source grants) that is no longer active is
// policy_rejected; any other difference of the normalized decisions, such as
// an alternative grant now selected, is conflict.
func soloDecisionContinuity(previous, fresh scopepolicy.Decision, policy scopepolicy.Configuration, now time.Time) error {
	for scope, g := range previous.Grants {
		if f, ok := fresh.Grants[scope]; ok && f.ID == g.ID {
			continue
		}
		if !soloGrantLive(policy, g.ID, now) {
			return soloAuthorityLost()
		}
	}
	for id, p := range previous.Permissions {
		if _, ok := fresh.Permissions[id]; !ok {
			return soloAuthorityLost()
		}
		for _, w := range p.Witnesses {
			if w.GrantID != "" && !soloGrantLive(policy, w.GrantID, now) {
				return soloAuthorityLost()
			}
		}
	}
	if !scopepolicy.NormalizedEqual(fresh, previous) {
		return soloIntegrityChanged("authority of a used decision")
	}
	return nil
}

// soloGrantLive reports a grant or promotion active at now, a promotion also
// requiring every source grant it cites.
func soloGrantLive(policy scopepolicy.Configuration, id string, now time.Time) bool {
	live := func(g scopepolicy.Grant) bool {
		return g.Active && !now.Before(g.IssuedAt) && now.Before(g.ExpiresAt)
	}
	for _, g := range policy.Grants {
		if g.ID == id {
			return live(g)
		}
	}
	for _, p := range policy.Promotions {
		if p.Grant.ID != id {
			continue
		}
		if !live(p.Grant) {
			return false
		}
		for _, ref := range p.SourceGrants {
			if !soloGrantLive(policy, ref.ID, now) {
				return false
			}
		}
		return true
	}
	return false
}
