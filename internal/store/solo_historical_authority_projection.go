package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The physical image has no independent authority. Every consumer compares its
// entire ordered content to a canonical body authenticated by its native owner.
func checkSoloAuthorityObjectProjection(ctx context.Context, tx erasureBasisReader, a soloHistoricalAuthority, digest string) error {
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 73 {
		return nil
	}
	var count, size int
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(object_id AS BLOB))+length(CAST(authority_digest AS BLOB))),0) FROM erasure_basis_solo_authority_objects WHERE image_kind=? AND image_id=?`, a.Kind, a.Image).Scan(&count, &size); err != nil {
		return err
	}
	if count != len(a.Objects) || count > scopepolicy.MaxGraphObjects || size > 100 {
		return errErasureBasisSourceProjection
	}
	rows, err := tx.QueryContext(ctx, `SELECT ordinal,object_id,object_revision,authority_digest FROM erasure_basis_solo_authority_objects WHERE image_kind=? AND image_id=? ORDER BY ordinal`, a.Kind, a.Image)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var ordinal int
		var id, seal string
		var revision int64
		if err = rows.Scan(&ordinal, &id, &revision, &seal); err != nil {
			return err
		}
		if i >= len(a.Objects) || ordinal != i || id != a.Objects[i].ID || revision != a.Objects[i].Revision || seal != digest {
			return errErasureBasisSourceProjection
		}
		i++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if i != len(a.Objects) {
		return errErasureBasisSourceProjection
	}
	return nil
}

func insertSoloAuthorityObjectProjection(ctx context.Context, tx *sql.Tx, a soloHistoricalAuthority, raw string) error {
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 73 {
		return nil
	}
	_, canonical, err := makeSoloHistoricalAuthority(a.Core, a.Kind, a.Image, a.Atom, a.Revision, a.Objects)
	if err != nil {
		return err
	}
	if raw != canonical || a.Version != 1 {
		return errErasureBasisSourceProjection
	}
	digest := soloDigest([]byte(raw))
	for i, o := range a.Objects {
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_basis_solo_authority_objects(image_kind,image_id,ordinal,object_id,object_revision,authority_digest) VALUES(?,?,?,?,?,?)`, a.Kind, a.Image, i, o.ID, o.Revision, digest); err != nil {
			return err
		}
	}
	return checkSoloAuthorityObjectProjection(ctx, erasureBasisSQLTx{tx}, a, digest)
}

// Explicit bootstrap prerequisite, never a mutation-time inventory scan. The
// caller owns a dedicated transaction and MUST roll it back on any error. A
// bounded complete catalog is authenticated before it can support discovery;
// no current authorization snapshot is substituted for missing historical data.
func (s *Store) backfillSoloAuthorityObjectProjection(ctx context.Context, tx *sql.Tx, maxOwners, maxBytes int) error {
	if maxOwners < 1 || maxBytes < 98304 {
		return errErasureBasisMutationBudget
	}
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 73 {
		return errErasureBasisSourceProjection
	}
	var kind, image string
	owners, retained := 0, 0
	for {
		var nextKind, nextImage, atom string
		var revision int64
		err := tx.QueryRowContext(ctx, `SELECT CASE WHEN length(image_kind)<=7 THEN image_kind END,CASE WHEN length(image_id)=36 THEN image_id END,CASE WHEN length(atom_id)=36 THEN atom_id END,atom_revision FROM solo_historical_authority WHERE (image_kind,image_id)>(?,?) ORDER BY image_kind,image_id LIMIT 1`, kind, image).Scan(&nextKind, &nextImage, &atom, &revision)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			return err
		}
		if owners >= maxOwners || retained > maxBytes-98304 {
			return errErasureBasisMutationBudget
		}
		if err = erasureBasisBoundedRow(ctx, erasureBasisSQLTx{tx}, `SELECT count(*),coalesce(max(max(length(CAST(core_id AS BLOB)),length(CAST(authority_metadata AS BLOB)),length(CAST(authority_digest AS BLOB)))),0) FROM solo_historical_authority WHERE image_kind=? AND image_id=?`, 65536, nextKind, nextImage); err != nil {
			return err
		}
		// This existing retained reader authenticates digest, canonical bytes, native
		// owner identity and current core before returning the historical Objects.
		a, err := s.soloHistoricalAuthority(ctx, tx, nextKind, nextImage, atom, revision)
		if err != nil {
			return err
		}
		_, raw, err := makeSoloHistoricalAuthority(a.Core, a.Kind, a.Image, a.Atom, a.Revision, a.Objects)
		if err != nil {
			return err
		}
		retained += len(raw) + 128*len(a.Objects)
		owners++
		var count int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_solo_authority_objects WHERE image_kind=? AND image_id=?`, a.Kind, a.Image).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			err = insertSoloAuthorityObjectProjection(ctx, tx, a, raw)
		} else {
			err = checkSoloAuthorityObjectProjection(ctx, erasureBasisSQLTx{tx}, a, soloDigest([]byte(raw)))
		}
		if err != nil {
			return err
		}
		key, err := encodeErasureBasisNativeKey(ctx, "solo_historical_authority", []any{a.Kind, a.Image})
		if err != nil {
			return err
		}
		if _, err = captureErasureBasisNativeUsing(ctx, erasureBasisSQLTx{tx}, "solo_historical_authority", key); err != nil {
			return err
		}
		kind, image = nextKind, nextImage
	}
	// Orphans must not disappear behind the authenticated-owner join. This is a
	// bootstrap terminal check, not an inverse route on a native mutation.
	var orphan int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_solo_authority_objects p WHERE NOT EXISTS(SELECT 1 FROM solo_historical_authority a WHERE a.image_kind=p.image_kind AND a.image_id=p.image_id))`).Scan(&orphan); err != nil {
		return err
	}
	if orphan != 0 {
		return errErasureBasisSourceProjection
	}
	if _, err := tx.ExecContext(ctx, `UPDATE erasure_basis_solo_authority_projection_state SET complete=1 WHERE singleton=1`); err != nil {
		return err
	}
	if err := requireSoloAuthorityObjectProjection(ctx, erasureBasisSQLTx{tx}); err != nil {
		return err
	}
	return ctx.Err()
}

func requireSoloAuthorityObjectProjection(ctx context.Context, tx erasureBasisReader) error {
	var complete int
	if err := tx.QueryRowContext(ctx, `SELECT complete FROM erasure_basis_solo_authority_projection_state WHERE singleton=1`).Scan(&complete); err != nil {
		return err
	}
	if complete != 1 {
		return errErasureBasisSourceProjection
	}
	return nil
}
