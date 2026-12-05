package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
)

func insertValueProfile(ctx context.Context, tx *sql.Tx, atom domain.Atom) error {
	return insertValueProfileArmed(ctx, tx, atom, nil)
}

func insertValueProfileArmed(ctx context.Context, tx *sql.Tx, atom domain.Atom, owner *compositionPersistence) error {
	if err := atom.Value.Validate(); err != nil {
		return err
	}
	var version int
	if err := compositionPersistenceQueryRow(ctx, tx, owner, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 15 {
		return nil // historical pre-015 migration fixtures only
	}
	raw, err := json.Marshal(atom.Value)
	if err != nil {
		return err
	}
	_, err = compositionExec(ctx, tx, owner, 0, false, "INSERT INTO atom_value_profiles(atom_id,profile) VALUES(?,?)", atom.ID, string(raw))
	return err
}

// The caller must first pass the atom's ordinary scope/membership read gate.
// A pre-015 test fixture has no profile table; a current schema missing its
// profile row is synthesized; a current schema missing one is corrupt.
func readValueProfile(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, atomID string) (domain.ValueProfile, error) {
	return readValueProfilePrepared(ctx, q, nil, atomID)
}

func readValueProfilePrepared(ctx context.Context, q epochQuerier, p *compositionPreparation, atomID string) (profile domain.ValueProfile, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			profile = domain.ValueProfile{}
			retErr = err
		}
	}()
	var raw string
	err := compositionQueryRow(ctx, q, p, "SELECT profile FROM atom_value_profiles WHERE atom_id=?", atomID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ValueProfile{}, fmt.Errorf("atom value profile row is missing")
	}
	if err != nil {
		if compositionFenceFailure(err) {
			return domain.ValueProfile{}, err
		}
		var version int
		if compositionQueryRow(ctx, q, p, "PRAGMA user_version").Scan(&version) == nil && version < 15 {
			return domain.LegacyUnknownValueProfile(), nil
		}
		return domain.ValueProfile{}, err
	}
	if err = json.Unmarshal([]byte(raw), &profile); err != nil {
		return profile, err
	}
	if err = profile.Validate(); err != nil {
		return domain.ValueProfile{}, err
	}
	return profile, nil
}
