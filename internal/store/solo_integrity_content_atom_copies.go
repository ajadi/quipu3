package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/ajadi/quipu3/internal/domain"
)

// This descriptor covers only retained tag/profile source bindings. It proves
// neither content equality nor deleted bytes, and grants no physical copy right.
type soloIntegrityAtomCopies struct {
	Core, Schema, Digest  string
	Epoch, Tags, Profiles int64
}

type soloIntegrityAtomCopyCursor struct {
	guard          *soloIntegrityAtomSourceCursor
	phase          int
	last           int64
	first          bool
	tags, profiles int64
}

func (s *Store) beginSoloIntegrityAtomCopies(ctx context.Context, g *leaseTransaction, owner soloIntakeAdmission) (c *soloIntegrityAtomCopyCursor, err error) {
	// Reuse only the immutable transaction/schema/owner fence. The atoms/events
	// cursor is never advanced and its family descriptor is never inherited.
	guard, err := s.beginSoloIntegrityAtomSources(ctx, g, owner)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = guard.reject(soloIntegrityWorkError(ctx, err))
			c = nil
		}
	}()
	work := ctx
	var invalid, oversized bool
	err = g.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atom_tags WHERE atom_id='') OR EXISTS(SELECT 1 FROM atom_value_profiles WHERE atom_id=''), EXISTS(SELECT 1 FROM atom_tags WHERE length(CAST(atom_id AS BLOB))>65536) OR EXISTS(SELECT 1 FROM atom_value_profiles WHERE length(CAST(atom_id AS BLOB))>65536)`).Scan(&invalid, &oversized)
	if err != nil {
		return nil, err
	}
	if invalid {
		return nil, domain.Fail("not_available", "empty atom copy parent is unaccounted")
	}
	if oversized {
		return nil, domain.Fail("backpressure", "atom copy identity exceeds metadata budget")
	}
	guard.digest = sha256.New()
	if err = guard.encode([]any{"solo-integrity-atom-copies/v1", guard.core, guard.schema, guard.owner.epoch, guard.owner.principal, guard.owner.binding, guard.owner.kind, guard.owner.selector}); err != nil {
		return nil, err
	}
	if err = guard.fence(work); err != nil {
		return nil, err
	}
	return &soloIntegrityAtomCopyCursor{guard: guard, first: true}, nil
}

// Step independently enumerates at most 64 physical SQL rows. Starting with an
// explicit first-page predicate includes zero/negative rowids without omission.
func (c *soloIntegrityAtomCopyCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "atom copy cursor is missing")
	}
	g := c.guard
	defer func() {
		if err != nil {
			done = false
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = g.fence(work); err != nil {
		return false, err
	}
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(work, g.store, g.lease.tx))
	for rows := 0; rows < 64 && c.phase < 2; {
		if err = g.fence(work); err != nil {
			return false, err
		}
		var row, bytes int64
		var atom string
		query := `SELECT rowid,atom_id,length(CAST(tag AS BLOB)) FROM atom_tags WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`
		if c.phase == 1 {
			query = `SELECT rowid,atom_id,length(CAST(profile AS BLOB)) FROM atom_value_profiles WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`
		}
		err = g.lease.tx.QueryRowContext(proof, query, c.first, c.last).Scan(&row, &atom, &bytes)
		if err == sql.ErrNoRows {
			c.phase++
			c.first = true
			c.last = 0
			err = nil
			continue
		}
		if err != nil {
			return false, err
		}
		if domain.ValidateSoloID(atom) != nil || bytes < 1 {
			return false, domain.Fail("not_available", "atom copy identity is invalid")
		}
		var scope, model, event string
		var revision int64
		// Parent lookup follows independent copy enumeration, so foreign-key
		// corruption cannot disappear through a join.
		if err = g.lease.tx.QueryRowContext(proof, `SELECT scope_key,authorization_model,revision FROM atoms WHERE id=?`, atom).Scan(&scope, &model, &revision); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "orphan atom copy is unaccounted"))
		}
		if model != "scope-policy-v1" || revision < 1 {
			return false, domain.Fail("not_available", "atom copy lacks managed historical authority")
		}
		var count, minimum, maximum int64
		if err = g.lease.tx.QueryRowContext(proof, `SELECT count(*),coalesce(min(atom_revision),0),coalesce(max(atom_revision),0) FROM events WHERE atom_id=?`, atom).Scan(&count, &minimum, &maximum); err != nil {
			return false, err
		}
		if count != revision || minimum != 1 || maximum != revision {
			return false, domain.Fail("not_available", "atom copy revision lineage is incomplete")
		}
		if err = g.lease.tx.QueryRowContext(proof, `SELECT id FROM events WHERE atom_id=? AND atom_revision=? AND scope_key=?`, atom, revision, scope).Scan(&event); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "atom copy has no exact head event"))
		}
		var redacted bool
		kind, copyRevision := "atom_tag", row
		if c.phase == 1 {
			kind, copyRevision = "atom_profile", revision
		}
		if err = g.lease.tx.QueryRowContext(proof, `SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)`, kind, atom, copyRevision).Scan(&redacted); err != nil {
			return false, err
		}
		if redacted {
			return false, domain.Fail("not_available", "erased atom copy has no content authority")
		}
		var sealBytes int64
		if err = g.lease.tx.QueryRowContext(proof, `SELECT length(CAST(authority_metadata AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(authority_digest AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, atom, revision).Scan(&sealBytes); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "atom copy lacks bounded historical metadata"))
		}
		if sealBytes > 131072 {
			return false, domain.Fail("backpressure", "atom copy authority exceeds metadata budget")
		}
		a, e := g.store.soloHistoricalAuthority(proof, g.lease.tx, "event", event, atom, revision)
		if e != nil {
			return false, e
		}
		expiry, e := g.store.soloHistoricalReadAuthority(proof, g.lease.tx, g.owner, a, "get", "history")
		if e != nil {
			return false, e
		}
		if err = g.lease.narrowExpiry(expiry); err != nil {
			return false, err
		}
		if err = g.encode([]any{kind, row, atom, revision, event, bytes, a}); err != nil {
			return false, err
		}
		if c.phase == 0 {
			c.tags++
		} else {
			c.profiles++
		}
		c.last, c.first = row, false
		rows++
	}
	if err = g.fence(work); err != nil {
		return false, err
	}
	return c.phase == 2, nil
}

func (c *soloIntegrityAtomCopyCursor) Finalize(ctx context.Context) (result soloIntegrityAtomCopies, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityAtomCopyCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityAtomCopies, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "atom copy cursor is missing")
	}
	g := c.guard
	defer func() {
		if err != nil {
			result = soloIntegrityAtomCopies{}
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = g.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 2 {
		return result, domain.Fail("not_available", "atom copy inventory is incomplete")
	}
	return soloIntegrityAtomCopies{Core: g.core, Schema: g.schema.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Tags: c.tags, Profiles: c.profiles}, nil
}
