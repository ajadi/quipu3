package store

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"sync"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type soloAuthoritySnapshotKey struct{}

type soloAuthoritySnapshotEntry struct {
	snapshot scopepolicy.Snapshot
	revision int64
}

type soloAuthoritySnapshots struct {
	store   *Store
	tx      *sql.Tx
	mu      sync.Mutex
	entries map[bool]*soloAuthoritySnapshotEntry
}

// Opt in only for one read-only canonical proof phase. The caller must not
// mutate authority metadata during that phase or pass this context to admission,
// commit or publication. Each plan/replan gets a new context, even in the same
// transaction. Prepared composition reads deliberately remain uncached.
//
// A reuse rechecks the policy epoch, the configuration revision and the restore
// barrier, and nothing else: a write to an object guard, a membership or an atom
// between two reads that leaves the epoch alone would be served the old
// metadata. No write of any kind through tx is therefore allowed in the phase.
func withSoloAuthoritySnapshot(ctx context.Context, s *Store, tx *sql.Tx) context.Context {
	return context.WithValue(ctx, soloAuthoritySnapshotKey{}, &soloAuthoritySnapshots{
		store: s, tx: tx, entries: make(map[bool]*soloAuthoritySnapshotEntry),
	})
}

// read returns the caller's own copy of the phase snapshot.
func (c *soloAuthoritySnapshots) read(ctx context.Context, erasure bool, load func() (scopepolicy.Snapshot, int64, error)) (scopepolicy.Snapshot, int64, error) {
	var zero scopepolicy.Snapshot
	entry, err := c.shared(ctx, erasure, load)
	if err != nil {
		return zero, 0, err
	}
	snapshot := cloneSoloAuthoritySnapshot(entry.snapshot)
	if err = authorizationContextError(ctx); err != nil {
		return zero, 0, err
	}
	return snapshot, entry.revision, nil
}

// shared returns the phase's stored snapshot after the same live checks as
// read, without copying it. An entry is never changed once stored, only
// replaced: one entry is one loaded generation of the canonical object
// metadata, and its identity is what a phase memo binds to. The caller must
// not change anything reachable from it.
func (c *soloAuthoritySnapshots) shared(ctx context.Context, erasure bool, load func() (scopepolicy.Snapshot, int64, error)) (*soloAuthoritySnapshotEntry, error) {
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	if entry, ok := c.entries[erasure]; ok {
		// Do not cache the restore barrier or the live policy fence. The SQL
		// transaction fixes canonical object metadata only for this proof phase.
		if !erasure {
			if err := erasureRestoreAvailable(ctx, c.tx); err != nil {
				return nil, err
			}
		}
		var epoch, revision int64
		if err := c.tx.QueryRowContext(ctx, `SELECT p.epoch,c.revision FROM policy_state p JOIN authorization_config c ON c.singleton=p.singleton WHERE p.singleton=1`).Scan(&epoch, &revision); err != nil {
			return nil, err
		}
		if err := authorizationContextError(ctx); err != nil {
			return nil, err
		}
		if epoch == entry.snapshot.Epoch && revision == entry.revision {
			return entry, nil
		}
		// Unexpected same-transaction authority changes cannot reuse old proof.
		delete(c.entries, erasure)
	}
	snapshot, revision, err := load()
	if err != nil {
		return nil, err
	}
	if err = authorizationContextError(ctx); err != nil {
		return nil, err
	}
	entry := &soloAuthoritySnapshotEntry{cloneSoloAuthoritySnapshot(snapshot), revision}
	c.entries[erasure] = entry
	if err = authorizationContextError(ctx); err != nil {
		delete(c.entries, erasure)
		return nil, err
	}
	return entry, nil
}

// Historical-source readers enrich maps, memberships and guards in place.
// No caller may mutate either the stored base snapshot or another caller's copy.
func cloneSoloAuthoritySnapshot(snapshot scopepolicy.Snapshot) scopepolicy.Snapshot {
	snapshot.Scopes = maps.Clone(snapshot.Scopes)
	snapshot.Objects = maps.Clone(snapshot.Objects)
	for id, object := range snapshot.Objects {
		object.Memberships = slices.Clone(object.Memberships)
		object.Guard.Endpoints = slices.Clone(object.Guard.Endpoints)
		object.Guard.Sources = slices.Clone(object.Guard.Sources)
		object.Guard.Restrictions = slices.Clone(object.Guard.Restrictions)
		snapshot.Objects[id] = object
	}
	snapshot.Policy = cloneSoloAuthorityPolicy(snapshot.Policy)
	return snapshot
}

// cloneSoloAuthorityRoot is the caller's own copy of a snapshot without its
// objects.
func cloneSoloAuthorityRoot(snapshot scopepolicy.Snapshot) scopepolicy.Snapshot {
	snapshot.Scopes = maps.Clone(snapshot.Scopes)
	snapshot.Objects = map[string]scopepolicy.Object{}
	snapshot.Policy = cloneSoloAuthorityPolicy(snapshot.Policy)
	return snapshot
}

func cloneSoloAuthorityPolicy(policy scopepolicy.Configuration) scopepolicy.Configuration {
	policy.Bindings = slices.Clone(policy.Bindings)
	policy.Grants = slices.Clone(policy.Grants)
	policy.Denies = slices.Clone(policy.Denies)
	policy.Promotions = slices.Clone(policy.Promotions)
	for i := range policy.Promotions {
		p := &policy.Promotions[i]
		p.EligibleSources = slices.Clone(p.EligibleSources)
		p.Destinations = slices.Clone(p.Destinations)
		p.SourceGrants = slices.Clone(p.SourceGrants)
	}
	return policy
}
