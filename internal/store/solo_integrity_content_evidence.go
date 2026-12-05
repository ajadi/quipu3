package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Evidence is immutable at version one. This descriptor authenticates only its
// live SQL source bindings, not payload equality, other tables or deleted bytes.
type soloIntegrityContentEvidence struct {
	Core, Schema, AtomSources, Digest string
	Epoch, Evidence, Erased           int64
}

type soloIntegrityEvidenceCursor struct {
	guard               *soloIntegrityAtomSourceCursor
	parent              *soloIntegrityAtomSourceCursor
	sources             soloIntegrityAtomSources
	compose             *soloIntegrityComposeCursor
	composed            soloIntegrityContentCompose
	last, count, erased int64
	first, done         bool
}

func (s *Store) beginSoloIntegrityContentEvidence(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, composition ...*soloIntegrityComposeCursor) (*soloIntegrityEvidenceCursor, error) {
	if s == nil || atoms == nil || atoms.store != s {
		return nil, domain.Fail("not_available", "evidence inventory requires its completed source cursor")
	}
	work := ctx
	if err := soloEvidencePolicyBounds(work, atoms.lease.tx); err != nil {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, err))
	}
	sources, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	if len(composition) > 1 || len(composition) == 1 && composition[0] == nil {
		return nil, domain.Fail("not_available", "evidence composition is ambiguous or missing")
	}
	c := &soloIntegrityEvidenceCursor{parent: atoms, sources: sources, first: true}
	if len(composition) == 1 {
		c.compose = composition[0]
		if c.compose.parent != atoms {
			return nil, domain.Fail("not_available", "evidence composition source differs")
		}
		c.composed, err = c.compose.Finalize(work)
		if err != nil {
			return nil, err
		}
	}
	// An independent digest must never mutate the completed prerequisite proof.
	guard := *atoms
	guard.digest = sha256.New()
	c.guard = &guard
	if err = c.fence(work); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	if err = guard.encode([]any{"solo-content-evidence/v3", sources, c.composed, guard.owner.principal, guard.owner.binding, guard.owner.kind, guard.owner.selector}); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (c *soloIntegrityEvidenceCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityEvidenceCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.parent == nil {
		return domain.Fail("not_available", "evidence cursor is missing")
	}
	// The parent fence also prepares policy metadata. Bound it before either
	// that preparation or the per-evidence provenance snapshots hydrate strings.
	if err := soloEvidencePolicyBounds(ctx, c.guard.lease.tx); err != nil {
		return err
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	current, err := c.parent.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if current != c.sources {
		return domain.Fail("conflict", "evidence prerequisite source proof changed")
	}
	if c.compose != nil {
		if c.compose.parent != c.parent || c.compose.intake == nil || !soloIntegrityCatalogSameSource(c.guard, c.compose.intake.guard) {
			return domain.Fail("not_available", "evidence composition source differs")
		}
		completed, e := c.compose.finalizeWith(ctx, w)
		if e != nil {
			return e
		}
		if completed != c.composed {
			return domain.Fail("conflict", "evidence composition proof changed")
		}
	}
	return nil
}

func soloEvidencePolicyBounds(ctx context.Context, tx *sql.Tx) error {
	var configurations, configurationBytes, scopes, scopeBytes int64
	// Keep both aggregates fresh on every check, but read the adjacent metadata
	// together rather than making two database/sql round trips.
	if err := tx.QueryRowContext(ctx, `SELECT c.entries,c.total_bytes,s.entries,s.total_bytes
	 FROM (SELECT count(*) AS entries,coalesce(sum(length(CAST(configuration AS BLOB))),0) AS total_bytes FROM authorization_config) c
	 CROSS JOIN (SELECT count(*) AS entries,coalesce(sum(length(CAST(scope_id AS BLOB))),0) AS total_bytes FROM scope_registry) s`).Scan(&configurations, &configurationBytes, &scopes, &scopeBytes); err != nil {
		return err
	}
	if configurations != 1 {
		return domain.Fail("not_available", "evidence policy singleton is unavailable")
	}
	// MaxEntries is the evaluator's authoritative entry bound. Two MiB is
	// the frozen per-step buffer budget, shared by both hydrated inputs.
	if scopes > scopepolicy.MaxEntries || configurationBytes > 65536 || scopeBytes > (2<<20)-configurationBytes {
		return domain.Fail("backpressure", "evidence policy metadata exceeds snapshot budget")
	}
	return soloIntegrityContextError(ctx)
}

// Step enumerates the physical table independently, including zero/negative
// rowids and orphan receipts. No join or lifecycle filter may hide a row.
func (c *soloIntegrityEvidenceCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "evidence cursor is missing")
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
	for n := 0; n < 64 && !c.done; n++ {
		var row, size int64
		err = g.lease.tx.QueryRowContext(work, `SELECT rowid,length(CAST(evidence_id AS BLOB))+length(CAST(trusted_source AS BLOB))+length(CAST(statement_kind AS BLOB))+length(CAST(memberships AS BLOB))+length(CAST(privacy_class AS BLOB))+length(CAST(retention_class AS BLOB)) FROM evidence_records WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row, &size)
		if err == sql.ErrNoRows {
			c.done = true
			err = nil
			break
		}
		if err != nil {
			return false, err
		}
		if size > 32768 {
			return false, domain.Fail("backpressure", "evidence metadata exceeds row budget")
		}
		var id, source, kind, scopes, privacy, retention string
		var version, occurred, observed int64
		var valid sql.NullInt64
		if err = g.lease.tx.QueryRowContext(work, `SELECT evidence_id,evidence_version,trusted_source,statement_kind,memberships,occurred_at,observed_at,valid_at,privacy_class,retention_class FROM evidence_records WHERE rowid=?`, row).Scan(&id, &version, &source, &kind, &scopes, &occurred, &observed, &valid, &privacy, &retention); err != nil {
			return false, err
		}
		if domain.ValidateSoloID(id) != nil || !ValidIntakeNamespace(source) || version != 1 || privacy != "private" || retention != "retained" || valid.Valid && !selectionEventTime(valid.Int64) {
			return false, domain.Fail("not_available", "evidence immutable metadata is unaccounted")
		}
		switch kind {
		case "unknown", "observation", "proposal", "decision", "hypothesis", "correction":
		default:
			return false, domain.Fail("not_available", "evidence statement kind is malformed")
		}
		if _, err = knowledgeScopes(scopes); err != nil {
			return false, err
		}
		// Bound intake metadata before strings. Claimed actor and envelope are
		// neither selected nor needed to establish immutable source authority.
		var intakeSize int64
		if err = g.lease.tx.QueryRowContext(work, `SELECT length(CAST(source_namespace AS BLOB))+length(CAST(scopes AS BLOB))+length(CAST(event_id AS BLOB))+length(CAST(event_type AS BLOB))+length(CAST(payload_state AS BLOB)) FROM intake_events WHERE receipt_id=?`, id).Scan(&intakeSize); err != nil {
			return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "orphan evidence source is unaccounted"))
		}
		if intakeSize > 32768 {
			return false, domain.Fail("backpressure", "evidence intake metadata exceeds row budget")
		}
		var eventSource, eventScopes, eventID, eventType, payloadState string
		var eventOccurred, eventObserved int64
		var available, lifecycle bool
		if err = g.lease.tx.QueryRowContext(work, `SELECT e.source_namespace,e.scopes,e.event_id,e.event_type,e.payload_state,e.occurred_at,e.observed_at,EXISTS(SELECT 1 FROM intake_events e WHERE e.receipt_id=? `+erasureIntakeAvailableSQL+`),EXISTS(SELECT 1 FROM source_lifecycle_receipts WHERE evidence_id=?) FROM intake_events e WHERE e.receipt_id=?`, id, id, id).Scan(&eventSource, &eventScopes, &eventID, &eventType, &payloadState, &eventOccurred, &eventObserved, &available, &lifecycle); err != nil {
			return false, err
		}
		if source != eventSource || scopes != eventScopes || occurred != eventOccurred || observed != eventObserved || eventID == "" || len(eventID) > 128 || len(eventType) < 3 || len(eventType) > 64 {
			return false, domain.Fail("not_available", "evidence intake binding or live source is unavailable")
		}
		// Only a client.note/2 can report a valid time (SOLO-02); its bounded
		// value is part of the digest below.
		if valid.Valid && eventType != "client.note/2" {
			return false, domain.Fail("not_available", "evidence immutable metadata is unaccounted")
		}
		if !available {
			proof, erased, e := g.erasedNote(work, id)
			if e != nil {
				return false, e
			}
			if !erased || c.compose == nil || c.composed.Erased == 0 {
				return false, domain.Fail("not_available", "erased evidence requires exhaustive composition")
			}
			if err = g.encode([]any{"erased-evidence", row, id, version, source, kind, scopes, occurred, observed, valid, privacy, retention, eventID, eventType, payloadState, proof}); err != nil {
				return false, err
			}
			c.first, c.last, c.count, c.erased = false, row, c.count+1, c.erased+1
			if err = c.fence(work); err != nil {
				return false, err
			}
			continue
		}
		switch payloadState {
		case "original":
			if lifecycle {
				return false, domain.Fail("not_available", "original evidence lifecycle is unaccounted")
			}
		case "receipt":
			// Compose exhaustively enumerates every intake row in this exact
			// pinned TX. Its retained dispatcher authenticates this receipt's
			// immutable fingerprint, assertion history and lifecycle marker.
			// A standalone retained digest or a different source is insufficient.
			if c.compose == nil || c.composed.Retained == 0 || eventType != "client.note/2" || !lifecycle {
				return false, domain.Fail("not_available", "retained evidence requires exhaustive composition")
			}
		default:
			return false, domain.Fail("not_available", "evidence source form is unaccounted")
		}
		if err = erasureIdentityAvailable(work, g.lease.tx, "evidence", id); err != nil {
			return false, err
		}
		// Version one memberships are immutable: the same actual provenance
		// object is the historical and current object, not an atom approximation.
		for _, operation := range []string{"get", "history"} {
			snapshot, e := g.store.provenanceSnapshot(work, g.lease.tx, id, scopes)
			if e != nil {
				return false, e
			}
			now := soloAuthorityNow(work)
			decision, e := soloResolve(work, snapshot, soloVariantProvenance(g.store, id, scopes), g.owner.principal, &g.owner.selector, operation, now, g.owner.kind == "client")
			if e != nil {
				return false, e
			}
			permission, allowed := decision.Permissions[id]
			if !allowed || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 || decision.Epoch != g.owner.epoch || !decision.ExpiresAt.After(now) {
				return false, provenanceNotFound()
			}
			if err = g.lease.narrowExpiry(decision.ExpiresAt); err != nil {
				return false, err
			}
		}
		if err = g.encode([]any{row, id, version, source, kind, scopes, occurred, observed, valid, privacy, retention, eventID, eventType, payloadState}); err != nil {
			return false, err
		}
		c.first, c.last, c.count = false, row, c.count+1
		if err = c.fence(work); err != nil {
			return false, err
		}
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.done, nil
}

func (c *soloIntegrityEvidenceCursor) Finalize(ctx context.Context) (result soloIntegrityContentEvidence, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityEvidenceCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentEvidence, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "evidence cursor is missing")
	}
	g := c.guard
	defer func() {
		if err != nil {
			result = soloIntegrityContentEvidence{}
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if !c.done {
		return result, domain.Fail("backpressure", "evidence inventory is incomplete")
	}
	return soloIntegrityContentEvidence{Core: g.core, Schema: g.schema.Digest, AtomSources: c.sources.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Evidence: c.count, Erased: c.erased}, nil
}
