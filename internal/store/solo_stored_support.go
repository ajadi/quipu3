package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

// Applicability is separate from historical disclosure authority. Call only
// after the caller has admitted the exact stored object's metadata.
func requireSoloStoredSupport(ctx context.Context, tx *sql.Tx, kind, id string, revision int64) error {
	withdrawn, err := soloSupportWithdrawn(ctx, tx, domain.SoloTarget{Kind: kind, ID: id}, revision)
	if err != nil {
		return err
	}
	if withdrawn {
		return domain.Fail("conflict", "stored object support was withdrawn")
	}
	return nil
}

// Reserve the live database across synchronous publication after the original
// lease transaction has closed. Immutable support barriers do not use epochs.
func (s *Store) publishSoloStoredSupport(ctx context.Context, kind, id string, revision int64, recheck func(*sql.Tx) error, publish func() error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = requireSoloStoredSupport(ctx, tx, kind, id, revision); err != nil {
		return err
	}
	if err = recheck(tx); err != nil {
		return err
	}
	if err = publish(); err != nil {
		return err
	}
	if err = requireSoloStoredSupport(ctx, tx, kind, id, revision); err != nil {
		return err
	}
	return recheck(tx)
}
