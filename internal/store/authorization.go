package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type authorizedAccess struct {
	store            *Store
	decision         scopepolicy.Decision
	snapshot         scopepolicy.Snapshot
	supportMu        sync.Mutex
	supportFootprint map[soloAtomSupportKey]struct{}
}

// clone preserves the admitted decision and snapshot while taking an independent
// point-in-time copy of the retained exact causal support footprint.
func (a *authorizedAccess) clone() *authorizedAccess {
	a.supportMu.Lock()
	defer a.supportMu.Unlock()
	cloned := &authorizedAccess{store: a.store, decision: a.decision, snapshot: a.snapshot}
	if a.supportFootprint != nil {
		cloned.supportFootprint = make(map[soloAtomSupportKey]struct{}, len(a.supportFootprint))
		for key := range a.supportFootprint {
			cloned.supportFootprint[key] = struct{}{}
		}
	}
	return cloned
}

// Authorize consumes a principal resolved by the trusted authentication adapter.
// The selector only narrows registered scopes. No exported Decision is accepted.
func (s *Store) Authorize(ctx context.Context, principal string, selector *scopepolicy.Selector, operation string) (_ scopepolicy.Access, retErr error) {
	defer func() { s.recordAuthorizationDenial(retErr) }()
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	decision, err := snapshot.Resolve(principal, selector, operation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &authorizedAccess{store: s, decision: decision, snapshot: snapshot}, nil
}

func (s *Store) authorizationSnapshot(ctx context.Context, tx *sql.Tx) (scopepolicy.Snapshot, int64, error) {
	return s.authorizationSnapshotPrepared(ctx, tx, nil)
}

func (s *Store) authorizationSnapshotPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation) (snapshot scopepolicy.Snapshot, revision int64, retErr error) {
	return s.authorizationSnapshotMode(ctx, tx, p, false)
}

// Erasure retries need fresh policy metadata for the already sealed identities.
// Ordinary access must never reconstruct permissions for those identities.
func (s *Store) erasureAuthoritySnapshot(ctx context.Context, tx *sql.Tx) (scopepolicy.Snapshot, int64, error) {
	return s.authorizationSnapshotMode(ctx, tx, nil, true)
}

func (s *Store) authorizationSnapshotMode(ctx context.Context, tx *sql.Tx, p *compositionPreparation, erasure bool) (snapshot scopepolicy.Snapshot, revision int64, retErr error) {
	if p == nil {
		if cache, ok := ctx.Value(soloAuthoritySnapshotKey{}).(*soloAuthoritySnapshots); ok && cache.store == s && cache.tx == tx {
			return cache.read(ctx, erasure, func() (scopepolicy.Snapshot, int64, error) {
				return s.readAuthorizationSnapshotMode(ctx, tx, nil, erasure)
			})
		}
	}
	return s.readAuthorizationSnapshotMode(ctx, tx, p, erasure)
}

// soloAuthoritySnapshotLoadSeam lets a test count full snapshot loads. It is
// nil outside tests.
var soloAuthoritySnapshotLoadSeam func()

func (s *Store) readAuthorizationSnapshotMode(ctx context.Context, tx *sql.Tx, p *compositionPreparation, erasure bool) (snapshot scopepolicy.Snapshot, revision int64, retErr error) {
	if soloAuthoritySnapshotLoadSeam != nil {
		soloAuthoritySnapshotLoadSeam()
	}
	if !erasure {
		if err := erasureRestoreAvailable(ctx, tx); err != nil {
			return snapshot, 0, err
		}
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			snapshot, revision = scopepolicy.Snapshot{}, 0
			retErr = err
		}
	}()
	snapshot, revision, err := s.readAuthorizationRoot(ctx, tx, p)
	if err != nil {
		return snapshot, 0, err
	}
	filter := erasureAtomAvailableSQL
	if erasure {
		filter = ""
	}
	rows, err := compositionQueryRows(ctx, tx, p, `SELECT a.id,a.revision,g.guard FROM atoms a LEFT JOIN object_guards g ON g.atom_id=a.id WHERE a.authorization_model='scope-policy-v1'`+filter+` ORDER BY a.id LIMIT ?`, scopepolicy.MaxEntries+1)
	if err != nil {
		return snapshot, 0, err
	}
	for rows.Next() {
		var object scopepolicy.Object
		var raw sql.NullString
		if err = rows.Scan(&object.ID, &object.Revision, &raw); err != nil {
			rows.Close()
			return snapshot, 0, err
		}
		if !raw.Valid || json.Unmarshal([]byte(raw.String), &object.Guard) != nil {
			rows.Close()
			return snapshot, 0, domain.Fail("policy_unavailable", "object guard is unavailable")
		}
		snapshot.Objects[object.ID] = object
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return snapshot, 0, err
	}
	if len(snapshot.Objects) > scopepolicy.MaxEntries {
		return snapshot, 0, domain.Fail("policy_unavailable", "policy metadata bound exceeded")
	}
	rows, err = compositionQueryRows(ctx, tx, p, `SELECT m.atom_id,m.scope_id,m.revision FROM atom_memberships m JOIN atoms a ON a.id=m.atom_id WHERE m.active=1 AND a.authorization_model='scope-policy-v1'`+filter+` ORDER BY m.atom_id,m.scope_id`)
	if err != nil {
		return snapshot, 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id string
		var m scopepolicy.Membership
		if err = rows.Scan(&id, &m.Scope, &m.Revision); err != nil {
			return snapshot, 0, err
		}
		count++
		if count > scopepolicy.MaxEntries {
			return snapshot, 0, domain.Fail("policy_unavailable", "membership metadata bound exceeded")
		}
		object := snapshot.Objects[id]
		object.Memberships = append(object.Memberships, m)
		snapshot.Objects[id] = object
	}
	return snapshot, revision, rows.Err()
}

// readAuthorizationRoot reads the part of a snapshot that is not its objects:
// the epoch, the configuration revision, the policy and the registered scopes.
func (s *Store) readAuthorizationRoot(ctx context.Context, tx *sql.Tx, p *compositionPreparation) (scopepolicy.Snapshot, int64, error) {
	snapshot := scopepolicy.Snapshot{CoreID: s.identity, Scopes: map[string]bool{}, Objects: map[string]scopepolicy.Object{}}
	var revision int64
	var configuration string
	if err := compositionQueryRow(ctx, tx, p, `SELECT p.epoch,c.revision,c.configuration FROM policy_state p JOIN authorization_config c ON c.singleton=p.singleton WHERE p.singleton=1`).Scan(&snapshot.Epoch, &revision, &configuration); err != nil {
		return snapshot, 0, err
	}
	if err := json.Unmarshal([]byte(configuration), &snapshot.Policy); err != nil {
		return snapshot, 0, domain.Fail("policy_unavailable", "policy configuration is invalid")
	}
	scopes, err := membershipStringsPrepared(ctx, tx, p, "SELECT scope_id FROM scope_registry ORDER BY scope_id")
	if err != nil {
		return snapshot, 0, err
	}
	for _, scope := range scopes {
		snapshot.Scopes[scope] = true
	}
	return snapshot, revision, nil
}

// soloAuthorityRootLoadSeam lets a test count root snapshots read from the
// store, as opposed to copied from a phase snapshot. It is nil outside tests.
var soloAuthorityRootLoadSeam func()

// authorizationRootSnapshot is authorizationSnapshot with no objects: the
// epoch, the policy and the registered scopes, which is everything a
// resolution without object targets reads (the root variant). A caller that
// took the whole snapshot and emptied its objects gets the same value from
// here.
//
// Outside a proof phase it reads only those rows: no atom, guard or
// membership. Its cost then does not grow with the store, and it does not
// refuse for the reasons a full load refuses over object metadata: an
// unreadable guard, or more objects or memberships than the bound. A caller
// that relies on those refusals must keep the full load.
//
// In a proof phase that carries the phase snapshot it is a copy of that
// snapshot's root, of the same generation as every other read of the phase.
// If the phase has not loaded its snapshot yet this loads it, in full and with
// the refusals of a full load.
func (s *Store) authorizationRootSnapshot(ctx context.Context, tx *sql.Tx) (scopepolicy.Snapshot, error) {
	if cache, ok := ctx.Value(soloAuthoritySnapshotKey{}).(*soloAuthoritySnapshots); ok && cache.store == s && cache.tx == tx {
		entry, err := cache.shared(ctx, false, func() (scopepolicy.Snapshot, int64, error) {
			return s.readAuthorizationSnapshotMode(ctx, tx, nil, false)
		})
		if err != nil {
			return scopepolicy.Snapshot{}, err
		}
		root := cloneSoloAuthorityRoot(entry.snapshot)
		if err = authorizationContextError(ctx); err != nil {
			return scopepolicy.Snapshot{}, err
		}
		return root, nil
	}
	if soloAuthorityRootLoadSeam != nil {
		soloAuthorityRootLoadSeam()
	}
	if err := erasureRestoreAvailable(ctx, tx); err != nil {
		return scopepolicy.Snapshot{}, err
	}
	snapshot, _, err := s.readAuthorizationRoot(ctx, tx, nil)
	if err != nil {
		return scopepolicy.Snapshot{}, err
	}
	return snapshot, nil
}

func (a *authorizedAccess) current(ctx context.Context) error {
	if a == nil || a.store == nil {
		return domain.Fail("policy_rejected", "invalid access handle")
	}
	return a.currentUsing(ctx, a.store.db)
}

type epochQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func authorizationContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Deadline expiration is authoritative even if Err delivery lags.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (a *authorizedAccess) currentUsing(ctx context.Context, q epochQuerier) error {
	if a == nil || a.store == nil || a.decision.CoreID != a.store.identity {
		return domain.Fail("policy_rejected", "invalid access handle")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A context's deadline is stable. Capture it once without caching cancellation
	// or expiration, which must remain fresh at every authorization boundary.
	deadline, hasDeadline := ctx.Deadline()
	contextError := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hasDeadline && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return nil
	}
	if err := contextError(); err != nil {
		return err
	}
	var epoch int64
	if err := q.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&epoch); err != nil {
		if contextErr := contextError(); contextErr != nil {
			return contextErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return domain.Fail("policy_unavailable", "authorization epoch is unavailable")
	}
	if err := contextError(); err != nil {
		return err
	}
	if epoch != a.decision.Epoch {
		a.store.authorizationCounters.stale.Add(1)
		return domain.Fail("policy_rejected", "authorization changed; resolve again")
	}
	// Acquiring the connection and reading SQLite may outlive the lease.
	now := time.Now().UTC()
	if now.Before(a.decision.IssuedAt) || !now.Before(a.decision.ExpiresAt) {
		a.store.authorizationCounters.stale.Add(1)
		return domain.Fail("policy_rejected", "authorization lease expired")
	}
	return nil
}

// Publish holds the authority fence through serialization and the actual sink.
// The sink must not reenter this Store or retain the buffer for later publication.
// A policy mutation linearizes either before this check or after the sink returns.
func (a *authorizedAccess) Publish(ctx context.Context, sink func() error) error {
	if a == nil || a.store == nil || sink == nil {
		return domain.Invalid("publication requires an access handle and sink")
	}
	a.store.authority.RLock()
	defer a.store.authority.RUnlock()
	return a.publishSoloAtomSupport(ctx, sink)
}
