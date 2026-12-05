package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"math"

	"github.com/ajadi/quipu3/internal/domain"
)

// Canonical durable vectors only. Native vec0 pages are derived and are not
// authenticated by this descriptor. The proof admits at most 4,096 rows and
// 4 MiB of vectors: 1,365 vectors of the installed GTE model's 768 dimensions
// (TASK-160; owner-approved raise from 2 MiB). Legacy originals and erased vectors remain
// unavailable under the current managed-original parent proof.
type soloIntegrityContentVector struct {
	Core, Schema, AtomSources, AtomCopies, Digest string
	Epoch, Generations, Embeddings, Mappings      int64
}

type soloIntegrityVectorCursor struct {
	guard, atoms *soloIntegrityAtomSourceCursor
	copies       *soloIntegrityAtomCopyCursor
	sources      soloIntegrityAtomSources
	copySources  soloIntegrityAtomCopies
	phase        int
	last         int64
	first        bool
	counts       [3]int64
}

func (s *Store) beginSoloIntegrityContentVector(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor) (*soloIntegrityVectorCursor, error) {
	if s == nil || atoms == nil || copies == nil || atoms.store != s || !soloIntegrityCatalogSameSource(atoms, copies.guard) || atoms.lease == nil || atoms.lease.sanitationCutoff == nil {
		return nil, domain.Fail("not_available", "vectors require matching completed sanitation source")
	}
	work := ctx
	a, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	b, err := copies.Finalize(work)
	if err != nil {
		return nil, err
	}
	g := *atoms
	g.digest = sha256.New()
	c := &soloIntegrityVectorCursor{guard: &g, atoms: atoms, copies: copies, sources: a, copySources: b, first: true}
	var oversized, invalid bool
	err = g.lease.tx.QueryRowContext(work, `SELECT
 (SELECT count(*) FROM embedding_generations)>4096 OR (SELECT count(*) FROM atom_embeddings)>4096 OR (SELECT count(*) FROM atom_vec_rows)>4096 OR
 coalesce((SELECT sum(length(vector)) FROM atom_embeddings),0)>4194304 OR
 EXISTS(SELECT 1 FROM atom_embeddings WHERE length(CAST(atom_id AS BLOB))>256 OR length(vector)>32768) OR
 EXISTS(SELECT 1 FROM atom_vec_rows WHERE length(CAST(atom_id AS BLOB))>256) OR
 EXISTS(SELECT 1 FROM embedding_generations WHERE length(CAST(model_id AS BLOB))+length(CAST(model_revision AS BLOB))+length(CAST(adapter_version AS BLOB))+length(CAST(preparation AS BLOB))>4096),
 EXISTS(SELECT 1 FROM embedding_generations WHERE id<=0 OR dimensions<1 OR dimensions>8192 OR status NOT IN ('active','building','retired') OR vec_index_version NOT IN (0,1,2)) OR
 (SELECT count(*) FROM embedding_generations WHERE status='active')>1 OR (SELECT count(*) FROM embedding_generations WHERE status='building')>1`).Scan(&oversized, &invalid)
	if err == nil && oversized {
		err = domain.Fail("backpressure", "canonical vector corpus exceeds bounded proof")
	}
	if err == nil && invalid {
		err = domain.Fail("not_available", "vector generation identity is invalid")
	}
	if err == nil {
		err = g.encode([]any{"solo-content-vector/v1", a, b})
	}
	if err == nil {
		err = c.fence(work)
	}
	if err != nil {
		return nil, g.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (c *soloIntegrityVectorCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityVectorCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || !soloIntegrityCatalogSameSource(c.guard, c.atoms) || c.copies == nil || !soloIntegrityCatalogSameSource(c.guard, c.copies.guard) || c.guard.lease == nil || c.guard.lease.sanitationCutoff == nil {
		return domain.Fail("not_available", "vector source binding differs")
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	a, err := c.atoms.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	b, err := c.copies.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if a != c.sources || b != c.copySources {
		return domain.Fail("conflict", "vector parents changed")
	}
	return nil
}

// One physical row per call bounds hydrated vector bytes to 32768. Independent
// generation, embedding and mapping walks include orphan rows without joins.
func (c *soloIntegrityVectorCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "vector cursor is missing")
	}
	g := c.guard
	defer func() {
		if err != nil {
			done = false
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.phase == 3 {
		return true, nil
	}
	tables := []string{"embedding_generations", "atom_embeddings", "atom_vec_rows"}
	var row int64
	err = g.lease.tx.QueryRowContext(work, `SELECT rowid FROM `+tables[c.phase]+` WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
	if err == sql.ErrNoRows {
		c.phase++
		c.first = true
		c.last = 0
		return c.phase == 3, nil
	}
	if err != nil {
		return false, err
	}
	if c.phase == 0 {
		var model, revision, adapter, preparation, status string
		var dimensions, created, version int64
		err = g.lease.tx.QueryRowContext(work, `SELECT model_id,model_revision,dimensions,adapter_version,preparation,status,created_at,vec_index_version FROM embedding_generations WHERE id=?`, row).Scan(&model, &revision, &dimensions, &adapter, &preparation, &status, &created, &version)
		if err == nil && (model == "" || adapter == "" || created <= 0) {
			err = domain.Fail("not_available", "vector generation metadata is invalid")
		}
		// vec_index_version is a derived layout marker, not canonical identity.
		if err == nil {
			err = g.encode([]any{"generation", row, model, revision, dimensions, adapter, preparation, status, created})
		}
	} else {
		var atom string
		var generation, size, created int64
		if c.phase == 1 {
			err = g.lease.tx.QueryRowContext(work, `SELECT atom_id,generation_id,length(vector),created_at FROM atom_embeddings WHERE rowid=?`, row).Scan(&atom, &generation, &size, &created)
		} else {
			err = g.lease.tx.QueryRowContext(work, `SELECT atom_id,generation_id FROM atom_vec_rows WHERE vec_rowid=?`, row).Scan(&atom, &generation)
		}
		if err != nil {
			return false, err
		}
		if domain.ValidateSoloID(atom) != nil || generation <= 0 || (c.phase == 2 && row <= 0) {
			return false, domain.Fail("not_available", "vector parent identity is invalid")
		}
		var dimensions int64
		if err = g.lease.tx.QueryRowContext(work, `SELECT dimensions FROM embedding_generations WHERE id=?`, generation).Scan(&dimensions); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "orphan vector generation"))
		}
		if c.phase == 2 {
			var exists bool
			if err = g.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atom_embeddings WHERE atom_id=? AND generation_id=?)`, atom, generation).Scan(&exists); err != nil {
				return false, err
			}
			if !exists {
				return false, domain.Fail("not_available", "orphan vector mapping")
			}
		}
		if err = c.authority(work, atom, generation); err != nil {
			return false, err
		}
		if c.phase == 1 {
			if size != dimensions*4 || size < 4 || size > 32768 || created <= 0 {
				return false, domain.Fail("not_available", "canonical vector dimensions are inconsistent")
			}
			var vector []byte
			if err = g.lease.tx.QueryRowContext(work, `SELECT vector FROM atom_embeddings WHERE rowid=?`, row).Scan(&vector); err != nil {
				return false, err
			}
			for i := 0; i < len(vector); i += 4 {
				v := float64(math.Float32frombits(binary.LittleEndian.Uint32(vector[i : i+4])))
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return false, domain.Fail("not_available", "canonical vector is nonfinite")
				}
			}
			err = g.encode([]any{"embedding", row, atom, generation, created, vector})
		} else {
			err = g.encode([]any{"mapping", row, atom, generation})
		}
	}
	if err != nil {
		return false, err
	}
	c.counts[c.phase]++
	c.last, c.first = row, false
	if err = c.fence(work); err != nil {
		return false, err
	}
	return false, nil
}

func (c *soloIntegrityVectorCursor) authority(ctx context.Context, atom string, generation int64) error {
	g := c.guard
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(ctx, g.store, g.lease.tx))
	var revision int64
	var model, event string
	if err := g.lease.tx.QueryRowContext(proof, `SELECT revision,authorization_model FROM atoms WHERE id=?`, atom).Scan(&revision, &model); err != nil {
		return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "orphan vector atom"))
	}
	if model != "scope-policy-v1" || revision < 1 {
		return domain.Fail("not_available", "legacy vector source has no authenticated historical authority")
	}
	var redacted bool
	if err := g.lease.tx.QueryRowContext(proof, `SELECT EXISTS(SELECT 1 FROM erasure_atom_redactions WHERE copy_kind='atom_embedding' AND copy_id=? AND copy_revision=?)`, atom, generation).Scan(&redacted); err != nil {
		return err
	}
	if redacted {
		return domain.Fail("not_available", "erased vector content is unavailable")
	}
	if err := g.lease.tx.QueryRowContext(proof, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, atom, revision).Scan(&event); err != nil {
		return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "vector atom head event is missing"))
	}
	var bytes int64
	if err := g.lease.tx.QueryRowContext(proof, `SELECT length(CAST(authority_metadata AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(authority_digest AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, atom, revision).Scan(&bytes); err != nil {
		return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "vector historical authority is missing"))
	}
	if bytes > 30<<10 {
		return domain.Fail("backpressure", "vector authority metadata exceeds budget")
	}
	a, err := g.store.soloHistoricalAuthority(proof, g.lease.tx, "event", event, atom, revision)
	if err != nil {
		return err
	}
	expiry, err := g.store.soloHistoricalReadAuthority(proof, g.lease.tx, g.owner, a, "get", "history")
	if err != nil {
		return err
	}
	return g.lease.narrowExpiry(expiry)
}

func (c *soloIntegrityVectorCursor) Finalize(ctx context.Context) (result soloIntegrityContentVector, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityVectorCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentVector, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "vector cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentVector{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 3 {
		return result, domain.Fail("not_available", "vector inventory is incomplete")
	}
	g := c.guard
	return soloIntegrityContentVector{Core: g.core, Schema: g.schema.Digest, AtomSources: c.sources.Digest, AtomCopies: c.copySources.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Generations: c.counts[0], Embeddings: c.counts[1], Mappings: c.counts[2]}, nil
}
