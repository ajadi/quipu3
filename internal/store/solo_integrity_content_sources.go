package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"

	"github.com/ajadi/quipu3/internal/domain"
)

// This is only the atoms/events family. It grants no physical snapshot rights:
// other namespaces, derived bodies and deleted physical bytes remain unproved.
type soloIntegrityAtomSources struct {
	Core, Schema, Digest string
	Epoch, Atoms, Events int64
}

// A cursor belongs to one immutable, armed source transaction. It must never
// leave trusted composition or survive a mutation, commit or lease replacement.
// Intermediate progress is not a content authority descriptor.
type soloIntegrityAtomSourceCursor struct {
	store           *Store
	lease           *leaseTransaction
	owner           soloIntakeAdmission
	schema          soloIntegrityContentSchema
	changes, cookie int64
	core            string
	digest          hash.Hash
	phase           int
	last            string
	atoms, events   int64
	failed          bool
}

func (s *Store) beginSoloIntegrityAtomSources(ctx context.Context, g *leaseTransaction, owner soloIntakeAdmission) (c *soloIntegrityAtomSourceCursor, err error) {
	schema, err := s.soloIntegrityContentSchema(ctx, g)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = g.close()
			c = nil
		}
	}()
	c = &soloIntegrityAtomSourceCursor{store: s, lease: g, schema: schema, digest: sha256.New()}
	work := ctx
	if err = owner.prepare(work, s, g.tx); err != nil {
		return nil, err
	}
	c.owner = owner
	if g.sanitationCutoff != nil && !g.sanitationCutoff.cap.matches(owner) {
		return nil, sanitationUnavailable()
	}
	// The lease, not this cursor, owns expiry: every fresh decision narrows it.
	if err = g.narrowExpiry(owner.expiresAt); err != nil {
		return nil, err
	}
	if err = g.tx.QueryRowContext(work, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT core_id FROM core_metadata)`).Scan(&c.changes, &c.cookie, &c.core); err != nil {
		return nil, err
	}
	if c.core != s.identity {
		return nil, domain.Fail("integrity_failure", "atom source core differs")
	}
	// Reject oversized identities before driver strings are materialized. These
	// aggregates touch only identity metadata, never protected content columns.
	var invalid bool
	if err = g.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atoms WHERE id='') OR EXISTS(SELECT 1 FROM events WHERE id='' OR atom_id='')`).Scan(&invalid); err != nil {
		return nil, err
	}
	if invalid {
		return nil, domain.Fail("not_available", "empty atom source identity is unaccounted")
	}
	var oversized bool
	if err = g.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atoms WHERE length(CAST(id AS BLOB))+length(CAST(scope_key AS BLOB))+length(CAST(authorization_model AS BLOB))>65536) OR EXISTS(SELECT 1 FROM events WHERE length(CAST(id AS BLOB))+length(CAST(atom_id AS BLOB))+length(CAST(scope_key AS BLOB))>65536)`).Scan(&oversized); err != nil {
		return nil, err
	}
	if oversized {
		return nil, domain.Fail("backpressure", "atom source identity exceeds its metadata budget")
	}
	// The digest is scoped to the exact pinned catalog and authority epoch.
	if err = c.encode([]any{"solo-integrity-atom-sources/v1", c.core, schema, owner.epoch, owner.principal, owner.binding, owner.kind, owner.selector}); err != nil {
		return nil, err
	}
	if err = c.fence(work); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *soloIntegrityAtomSourceCursor) encode(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > 2<<20 {
		return domain.Fail("backpressure", "atom source metadata exceeds its buffer budget")
	}
	_, err = c.digest.Write(append(raw, '\n'))
	return err
}

func (c *soloIntegrityAtomSourceCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

// w is only the catalog's block-scoped owner witness; nil is the full fence.
func (c *soloIntegrityAtomSourceCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.failed || c.store == nil || c.lease == nil || c.lease.tx == nil || c.lease.store != c.store || c.digest == nil || c.lease.closed || c.lease.ctx == nil || c.lease.slot == nil {
		return domain.Fail("not_available", "atom source cursor lost its source lease")
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if err := c.lease.check(); err != nil {
		return err
	}
	var observed soloSanitationReadGeneration
	if cut := c.lease.sanitationCutoff; cut != nil {
		if cut.lease != c.lease {
			return domain.Fail("not_available", "atom source cutoff transaction differs")
		}
		// The cutoff reads these same scalars after its live owner callback.
		// No SQL or callback intervenes before this cursor checks its own
		// witness, so a second query would observe the same pinned generation.
		if err := cut.observeGenerationWith(ctx, &observed, w); err != nil {
			return err
		}
	} else {
		if err := c.lease.tx.QueryRowContext(ctx, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata)`).Scan(&observed.changes, &observed.cookie, &observed.epoch, &observed.core); err != nil {
			return err
		}
	}
	return c.checkObservedGeneration(ctx, observed)
}

func (c *soloIntegrityAtomSourceCursor) checkObservedGeneration(ctx context.Context, observed soloSanitationReadGeneration) error {
	// A closing/replaced lease used to fail the redundant SQL query. Preserve
	// that refusal even after a successful cutoff observation.
	if c == nil || c.failed || c.store == nil || c.lease == nil || c.lease.tx == nil || c.lease.store != c.store || c.digest == nil || c.lease.closed || c.lease.ctx == nil || c.lease.slot == nil {
		return domain.Fail("not_available", "atom source cursor lost its source lease")
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if observed.changes != c.changes || observed.cookie != c.cookie || observed.epoch != c.owner.epoch || observed.core != c.core {
		return domain.Fail("conflict", "atom source transaction changed during inventory")
	}
	return soloIntegrityContextError(ctx)
}

func (c *soloIntegrityAtomSourceCursor) reject(err error) error {
	// Results are classified at their actual work boundary before rejection.
	// A lapsed operation unit is restored and redone, never failed.
	if soloIntegrityLapsed(err) {
		return err
	}
	if c != nil {
		c.failed = true
		if c.lease != nil && c.lease.operation != nil {
			c.lease.operation.noteFailed(&c.failed)
		}
		if c.lease != nil {
			_ = c.lease.close()
		}
	}
	return err
}

// Step authenticates at most 64 rows. It streams bounded metadata into a hash;
// it never reads atom content/provenance or event payload. The writer reservation
// and original physical deadline remain held between steps.
func (c *soloIntegrityAtomSourceCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil {
		return false, domain.Fail("not_available", "atom source cursor is missing")
	}
	defer func() {
		if err != nil {
			done = false
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(work, c.store, c.lease.tx))
	for rows := 0; rows < 64 && c.phase < 2; {
		if err = c.fence(work); err != nil {
			return false, err
		}
		var id, atom, scope, model string
		var revision int64
		var size int
		if c.phase == 0 {
			err = c.lease.tx.QueryRowContext(proof, `SELECT id,scope_key,authorization_model,revision,length(CAST(id AS BLOB))+length(CAST(scope_key AS BLOB))+length(CAST(authorization_model AS BLOB)) FROM atoms WHERE id>? ORDER BY id LIMIT 1`, c.last).Scan(&id, &scope, &model, &revision, &size)
			atom = id
		} else {
			// Scan events themselves, never an inner join that hides orphan rows.
			err = c.lease.tx.QueryRowContext(proof, `SELECT id,atom_id,scope_key,atom_revision,length(CAST(id AS BLOB))+length(CAST(atom_id AS BLOB))+length(CAST(scope_key AS BLOB)) FROM events WHERE id>? ORDER BY id LIMIT 1`, c.last).Scan(&id, &atom, &scope, &revision, &size)
		}
		if err == sql.ErrNoRows {
			err = nil
			c.phase++
			c.last = ""
			continue
		}
		if err != nil {
			return false, err
		}
		if size > 65536 || domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(atom) != nil || revision < 1 {
			return false, domain.Fail("not_available", "atom source identity is unaccounted")
		}
		var event string
		if c.phase == 0 {
			if model != "scope-policy-v1" {
				return false, domain.Fail("not_available", "legacy atom lacks historical content authority")
			}
			var count, minimum, maximum int64
			if err = c.lease.tx.QueryRowContext(proof, `SELECT count(*),coalesce(min(atom_revision),0),coalesce(max(atom_revision),0) FROM events WHERE atom_id=?`, atom).Scan(&count, &minimum, &maximum); err != nil {
				return false, err
			}
			if minimum != 1 || maximum != revision || count != revision {
				return false, domain.Fail("not_available", "atom revision lineage is incomplete")
			}
			if err = c.lease.tx.QueryRowContext(proof, `SELECT id FROM events WHERE atom_id=? AND atom_revision=? AND scope_key=?`, atom, revision, scope).Scan(&event); err != nil {
				return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "atom head has no exact event binding"))
			}
		} else {
			var head int64
			var atomScope string
			if err = c.lease.tx.QueryRowContext(proof, `SELECT scope_key,authorization_model,revision FROM atoms WHERE id=?`, atom).Scan(&atomScope, &model, &head); err != nil {
				return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "orphan atom event is unaccounted"))
			}
			if model != "scope-policy-v1" || atomScope != scope || revision > head {
				return false, domain.Fail("not_available", "atom event binding differs")
			}
			event = id
		}
		// Bound the immutable metadata blob before the driver materializes it.
		var sealBytes int64
		if err = c.lease.tx.QueryRowContext(proof, `SELECT length(CAST(authority_metadata AS BLOB))+length(CAST(core_id AS BLOB))+length(CAST(authority_digest AS BLOB)) FROM solo_historical_authority WHERE image_kind='event' AND image_id=? AND atom_id=? AND atom_revision=?`, event, atom, revision).Scan(&sealBytes); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "atom event lacks exact bounded historical metadata"))
		}
		if sealBytes > 131072 {
			return false, domain.Fail("backpressure", "atom event authority exceeds its metadata budget")
		}
		a, e := c.store.soloHistoricalAuthority(proof, c.lease.tx, "event", event, atom, revision)
		if e != nil {
			return false, e
		}
		expiry, e := c.store.soloHistoricalReadAuthority(proof, c.lease.tx, c.owner, a, "get", "history")
		if e != nil {
			return false, e
		}
		if err = c.lease.narrowExpiry(expiry); err != nil {
			return false, err
		}
		// Exact physical Objects are derived from this authenticated historical
		// event closure, never from the current graph or a completion flag.
		if c.phase == 1 {
			if err = checkSoloIntegrityEventObjects(proof, c.lease.tx, a); err != nil {
				return false, err
			}
		}
		if err = c.encode([]any{c.phase, id, atom, scope, revision, a}); err != nil {
			return false, err
		}
		if c.phase == 0 {
			c.atoms++
		} else {
			c.events++
		}
		c.last = id
		rows++
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.phase == 2, nil
}

// Finalize returns a family-only descriptor after complete coverage. Even this
// descriptor is not a capability and cannot authorize raw physical copying.
func (c *soloIntegrityAtomSourceCursor) Finalize(ctx context.Context) (result soloIntegrityAtomSources, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityAtomSourceCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityAtomSources, err error) {
	if c == nil {
		return result, domain.Fail("not_available", "atom source cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityAtomSources{}
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 2 {
		return result, domain.Fail("not_available", "atom source inventory is incomplete")
	}
	return soloIntegrityAtomSources{Core: c.core, Schema: c.schema.Digest, Digest: hex.EncodeToString(c.digest.Sum(nil)), Epoch: c.owner.epoch, Atoms: c.atoms, Events: c.events}, nil

}
