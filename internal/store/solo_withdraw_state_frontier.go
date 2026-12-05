package store

import (
	"context"
	"database/sql"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
)

// A barrier's first inverse may wait for an admitted State tail. Processing
// unrelated events advances the global cursor/digest, but cannot invalidate an
// otherwise identical inverse. Re-prove the exact retained prefix before
// normalizing only that scheduling progress for the immutable witness compare.
// This is never used to admit a stale preview or to rewrite a retained receipt.
func (s *Store) soloWithdrawalResumeFrontiers(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, current, retained []soloWithdrawalEffect) ([]soloWithdrawalEffect, error) {
	conflict := func() ([]soloWithdrawalEffect, error) {
		return nil, domain.Fail("conflict", "withdrawal dependency frontier changed")
	}
	if len(current) != len(retained) {
		return conflict()
	}
	normalized := make([]soloWithdrawalEffect, len(current))
	copy(normalized, current)
	for i, fresh := range current {
		old := retained[i]
		if fresh.Target.Kind != "state" || reflect.DeepEqual(fresh.Frontier, old.Frontier) {
			continue
		}
		if fresh.Target != old.Target {
			return conflict()
		}
		var before, after soloStateFrontier
		if soloCompensationDecode(old.Frontier, &before) != nil || soloCompensationDecode(fresh.Frontier, &after) != nil {
			return nil, soloCompensationRecovery()
		}
		if before.Horizon != after.Horizon || before.Cursor < before.Horizon || after.Cursor <= before.Cursor || before.Before != after.Before || before.After != after.After || before.Current != after.Current {
			return conflict()
		}
		// Even a rejected or stale same-target intent changes its dependency
		// history. The fresh plan has already proved the complete processed tail.
		var sameTarget bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_effects WHERE sequence>? AND sequence<=? AND project_scope=? AND kind=? AND entity_id=?)`, before.Cursor, after.Cursor, fresh.Target.ProjectScope, fresh.Target.StateKind, fresh.Target.EntityID).Scan(&sameTarget); err != nil {
			return nil, err
		}
		if sameTarget {
			return conflict()
		}
		proofOwner := owner
		proofOwner.id = old.SessionID
		effect, err := s.soloTypedEffect(ctx, tx, proofOwner, old.SessionOrdinal)
		if err != nil {
			return nil, err
		}
		prefix, err := s.soloTypedStateThrough(ctx, tx, proofOwner, effect, before.Cursor)
		if err != nil {
			return nil, err
		}
		proved, ok := prefix.Frontier.(soloStateFrontier)
		if !ok || proved != before {
			return conflict()
		}
		normalized[i].Frontier = old.Frontier
	}
	return normalized, nil
}
