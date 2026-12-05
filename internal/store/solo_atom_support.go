package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func soloAtomSupportTarget(object scopepolicy.Object) domain.SoloTarget {
	kind := "atom"
	if len(object.Guard.Endpoints) == 2 {
		kind = "relation"
	}
	return domain.SoloTarget{Kind: kind, ID: object.ID}
}

// Applicability is separate from privacy. Prove the full exact privacy DAG first,
// then follow only causal sources and relation endpoints for support withdrawal.
// No atom body or historical payload is read by this preflight.
func (a *authorizedAccess) soloAtomSupportWithdrawn(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	if err := a.currentUsing(ctx, tx); err != nil {
		return false, err
	}
	if _, err := a.snapshot.GraphObjectBasis(id); err != nil {
		return false, err
	}
	seen := map[string]bool{}
	queue := []string{id}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if seen[current] {
			continue
		}
		seen[current] = true
		object := a.snapshot.Objects[current]
		withdrawn, err := soloSupportWithdrawn(ctx, tx, soloAtomSupportTarget(object), object.Revision)
		if err != nil || withdrawn {
			return withdrawn, err
		}
		for _, source := range object.Guard.Sources {
			if source.Role != "reference-only" {
				queue = append(queue, source.ID)
			}
		}
		queue = append(queue, object.Guard.Endpoints...)
	}
	return false, a.currentUsing(ctx, tx)
}

type soloAtomSupportKey struct {
	Target   domain.SoloTarget
	Revision int64
}

// Retain the exact applicability closure only after selection accepts it.
// Privacy-only references stay authorized but do not become causal support.
func (a *authorizedAccess) retainSoloAtomSupport(id string) {
	a.supportMu.Lock()
	defer a.supportMu.Unlock()
	if a.supportFootprint == nil {
		a.supportFootprint = map[soloAtomSupportKey]struct{}{}
	}
	seen := map[string]bool{}
	queue := []string{id}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if seen[current] {
			continue
		}
		seen[current] = true
		object := a.snapshot.Objects[current]
		a.supportFootprint[soloAtomSupportKey{soloAtomSupportTarget(object), object.Revision}] = struct{}{}
		for _, source := range object.Guard.Sources {
			if source.Role != "reference-only" {
				queue = append(queue, source.ID)
			}
		}
		queue = append(queue, object.Guard.Endpoints...)
	}
}

func (a *authorizedAccess) publishSoloAtomSupport(ctx context.Context, sink func() error) error {
	// The Store's immediate SQLite transaction reserves publication against other
	// writers as well as this process's authority lock. Sink must be synchronous.
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a.supportMu.Lock()
	footprint := make([]soloAtomSupportKey, 0, len(a.supportFootprint))
	for key := range a.supportFootprint {
		footprint = append(footprint, key)
	}
	a.supportMu.Unlock()
	check := func() error {
		if err := a.currentUsing(ctx, tx); err != nil {
			return err
		}
		for _, key := range footprint {
			withdrawn, err := soloSupportWithdrawn(ctx, tx, key.Target, key.Revision)
			if err != nil {
				return err
			}
			if withdrawn {
				return domain.Fail("policy_rejected", "selected support was withdrawn")
			}
		}
		return a.currentUsing(ctx, tx)
	}
	if err = check(); err != nil {
		a.store.recordAuthorizationDenial(err)
		return err
	}
	if err = sink(); err != nil {
		return err
	}
	return check()
}
