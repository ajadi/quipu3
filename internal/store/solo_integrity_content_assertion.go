package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/ajadi/quipu3/internal/domain"
)

// This descriptor covers the physical Assertion heads and immutable versions.
// It grants no copy authority. Retained client.note/2 evidence requires a
// completed composed proof on this exact pinned source; removed envelopes are never read.
type soloIntegrityContentAssertion struct {
	Core, Schema, AtomSources, AtomCopies, Compose, Digest string
	Epoch, Assertions, Versions, Erased                    int64
}

type soloIntegrityAssertionCursor struct {
	guard, atoms                  *soloIntegrityAtomSourceCursor
	copies                        *soloIntegrityAtomCopyCursor
	composed                      *soloIntegrityComposeCursor
	composition                   soloIntegrityContentCompose
	sources                       soloIntegrityAtomSources
	copySources                   soloIntegrityAtomCopies
	phase                         int
	first                         bool
	last, heads, versions, erased int64
	pendingID, pendingSource      string
	nextVersion, pendingHead      int64
}

func (s *Store) beginSoloIntegrityContentAssertion(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor) (*soloIntegrityAssertionCursor, error) {
	return s.beginSoloIntegrityAssertion(ctx, atoms, copies, nil)
}

func (s *Store) beginSoloIntegrityContentAssertionComposed(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, composed *soloIntegrityComposeCursor) (*soloIntegrityAssertionCursor, error) {
	if composed == nil {
		return nil, domain.Fail("not_available", "assertion composed proof is missing")
	}
	return s.beginSoloIntegrityAssertion(ctx, atoms, copies, composed)
}

func (s *Store) beginSoloIntegrityAssertion(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, composed *soloIntegrityComposeCursor) (*soloIntegrityAssertionCursor, error) {
	if s == nil || atoms == nil || copies == nil || atoms.store != s || !soloIntegrityCatalogSameSource(atoms, copies.guard) {
		return nil, domain.Fail("not_available", "assertion requires matching completed source and copy cursors")
	}
	// Check pointer/source identity before Finalize: rejecting a foreign proof
	// must not close its independent lease.
	if composed != nil && (composed.parent != atoms || !soloIntegrityCatalogSameSource(atoms, composed.parent)) {
		return nil, domain.Fail("not_available", "assertion composition parent differs")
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
	var composition soloIntegrityContentCompose
	if composed != nil {
		composition, err = composed.Finalize(work)
		if err != nil {
			return nil, err
		}
	}
	g := *atoms
	g.digest = sha256.New()
	identity := []any{"solo-content-assertion/v1", a, b, g.owner.principal, g.owner.binding}
	if composed != nil {
		identity = []any{"solo-content-assertion/v3", a, b, composition, g.owner.principal, g.owner.binding}
	}
	if err = g.encode(identity); err != nil {
		return nil, g.reject(soloIntegrityWorkError(ctx, err))
	}
	return &soloIntegrityAssertionCursor{guard: &g, atoms: atoms, copies: copies, sources: a, copySources: b, composed: composed, composition: composition, first: true}, nil
}

func (c *soloIntegrityAssertionCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityAssertionCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.atoms == nil || c.copies == nil || !soloIntegrityCatalogSameSource(c.guard, c.atoms) || !soloIntegrityCatalogSameSource(c.guard, c.copies.guard) {
		return domain.Fail("not_available", "assertion source binding differs")
	}
	if err := soloEvidencePolicyBounds(ctx, c.guard.lease.tx); err != nil {
		return err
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
		return domain.Fail("conflict", "assertion prerequisites changed")
	}
	if c.composed != nil {
		if c.composed.parent != c.atoms || !soloIntegrityCatalogSameSource(c.guard, c.composed.parent) {
			return domain.Fail("not_available", "assertion composition parent differs")
		}
		proof, err := c.composed.finalizeWith(ctx, w)
		if err != nil {
			return err
		}
		if proof != c.composition {
			return domain.Fail("conflict", "assertion composition changed")
		}
	}
	return nil
}

// Each call consumes one physical identity and at most 64KiB of row metadata.
// Heads and versions are enumerated independently; joins cannot hide orphans.
func (c *soloIntegrityAssertionCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "assertion cursor is missing")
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
	if c.phase == 2 {
		return true, nil
	}
	if c.pendingID != "" {
		var evidence string
		if err = g.lease.tx.QueryRowContext(work, `SELECT evidence_id FROM assertion_versions WHERE assertion_id=? AND version=? AND length(CAST(evidence_id AS BLOB))=36`, c.pendingID, c.nextVersion).Scan(&evidence); err != nil {
			return false, err
		}
		if domain.ValidateSoloID(evidence) != nil {
			return false, domain.Fail("not_available", "assertion history identity is malformed")
		}
		if err = c.evidence(work, evidence, c.pendingSource); err != nil {
			return false, err
		}
		c.nextVersion++
		if c.nextVersion > c.pendingHead {
			c.pendingID = ""
			c.pendingSource = ""
		}
		return false, c.fence(work)
	}
	table := "assertions"
	if c.phase == 1 {
		table = "assertion_versions"
	}
	var row int64
	err = g.lease.tx.QueryRowContext(work, `SELECT rowid FROM `+table+` WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
	if err == sql.ErrNoRows {
		c.phase++
		c.first = true
		c.last = 0
		return c.phase == 2, c.fence(work)
	}
	if err != nil {
		return false, err
	}
	if c.phase == 0 {
		err = c.head(work, row)
	} else {
		err = c.version(work, row)
	}
	if err != nil {
		return false, err
	}
	c.first, c.last = false, row
	return false, c.fence(work)
}

func (c *soloIntegrityAssertionCursor) head(ctx context.Context, row int64) error {
	var valid bool
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(a.assertion_id AS BLOB))=36 AND length(CAST(a.source_namespace AS BLOB)) BETWEEN 3 AND 128 AND a.current_version BETWEEN 1 AND 1024
 AND (SELECT count(*) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=a.current_version
 AND NOT EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=a.assertion_id AND (v.version NOT BETWEEN 1 AND a.current_version OR (v.version=1 AND (v.parent_version IS NOT NULL OR v.evidence_id!=a.assertion_id)) OR (v.version>1 AND v.parent_version IS NOT v.version-1)))
 FROM assertions a WHERE a.rowid=?`, row).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "assertion canonical head or chain is unavailable")
	}
	var id, source string
	var head int64
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT assertion_id,source_namespace,current_version FROM assertions WHERE rowid=?`, row).Scan(&id, &source, &head); err != nil {
		return err
	}
	if domain.ValidateSoloID(id) != nil || !ValidIntakeNamespace(source) {
		return domain.Fail("not_available", "assertion identity is malformed")
	}
	proof, erased, err := c.guard.erasedNote(ctx, id)
	if err != nil {
		return err
	}
	if !erased {
		if err = erasureIdentityAvailable(ctx, c.guard.lease.tx, "assertion", id); err != nil {
			return err
		}
	}
	if err = c.evidence(ctx, id, source); err != nil {
		return err
	}
	identity := []any{"head", row, id, source, head}
	if erased {
		if proof.Assertion != id || int64(proof.Head) != head {
			return soloIntegrityErasedUnavailable()
		}
		identity = []any{"erased-head", row, id, source, head, proof.Receipt}
	}
	if err = c.guard.encode(identity); err != nil {
		return err
	}
	c.heads++
	c.pendingID, c.pendingSource, c.nextVersion, c.pendingHead = id, source, 1, head
	return nil
}

func (c *soloIntegrityAssertionCursor) evidence(ctx context.Context, id, source string) error {
	if proof, erased, err := c.guard.erasedNote(ctx, id); err != nil {
		return err
	} else if erased {
		if c.composed == nil || c.composition.Erased == 0 || proof.Source != source {
			return domain.Fail("not_available", "erased assertion requires matching exhaustive composition")
		}
		return c.guard.fence(ctx)
	}
	var bounded bool
	if err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT e.evidence_version=1 AND e.trusted_source=? AND length(CAST(e.memberships AS BLOB))<=4096
 AND EXISTS(SELECT 1 FROM intake_events i WHERE i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at AND i.payload_state='original')
 AND NOT EXISTS(SELECT 1 FROM source_lifecycle_receipts l WHERE l.evidence_id=e.evidence_id)
 FROM evidence_records e WHERE e.evidence_id=?`, source, id).Scan(&bounded); err != nil {
		return err
	}
	if !bounded && c.composed != nil {
		// Exhaustive composition authenticated the immutable original fingerprint,
		// lifecycle marker and retained history. Bind this exact scalar row to that
		// proof; never replay its dispatcher or read the removed envelope here.
		if err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT e.evidence_version=1 AND e.trusted_source=? AND length(CAST(e.memberships AS BLOB))<=4096
 AND EXISTS(SELECT 1 FROM intake_events i JOIN memory_ingest_bindings m ON m.receipt_id=i.receipt_id
 WHERE i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at
 AND i.event_type='client.note/2' AND i.payload_state='receipt' AND m.fingerprint=i.fingerprint AND m.source_namespace=i.source_namespace AND m.memberships=i.scopes AND m.admitted_at=i.observed_at)
 AND EXISTS(SELECT 1 FROM (
 SELECT assertion_id,assertion_version,evidence_id FROM source_lifecycle_receipts WHERE operation='retain_receipt'
 UNION ALL SELECT assertion_id,assertion_version,evidence_id FROM source_retention_receipts WHERE operation='delete'
 ) r JOIN assertion_versions v ON v.assertion_id=r.assertion_id AND v.version=r.assertion_version
 WHERE r.evidence_id=e.evidence_id AND v.evidence_id=e.evidence_id)
 FROM evidence_records e WHERE e.evidence_id=?`, source, id).Scan(&bounded); err != nil {
			return err
		}
	}
	if !bounded {
		return domain.Fail("not_available", "assertion evidence requires an original or composed retained source")
	}
	var scopes string
	if err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT memberships FROM evidence_records WHERE evidence_id=?`, id).Scan(&scopes); err != nil {
		return err
	}
	if _, err := knowledgeScopes(scopes); err != nil {
		return err
	}
	return (&soloIntegrityIntakeCursor{guard: c.guard}).authority(ctx, id, scopes)
}

func (c *soloIntegrityAssertionCursor) version(ctx context.Context, row int64) error {
	var valid bool
	var size int64
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(v.assertion_id AS BLOB))+length(CAST(v.evidence_id AS BLOB))+length(CAST(v.supporting_roots AS BLOB))+length(CAST(v.opposing_roots AS BLOB))+length(CAST(v.interpretation AS BLOB))+coalesce(length(CAST(v.accepted_by AS BLOB)),0),
 length(CAST(v.assertion_id AS BLOB))=36 AND length(CAST(v.evidence_id AS BLOB))=36 AND v.version BETWEEN 1 AND 1024
 AND v.supporting_roots=json_array(json_object('evidence_id',v.evidence_id,'version',1)) AND v.opposing_roots='[]' AND length(CAST(v.interpretation AS BLOB))<=32768
 AND ((v.version=1 AND v.parent_version IS NULL AND v.evidence_id=v.assertion_id) OR (v.version>1 AND v.parent_version=v.version-1 AND EXISTS(SELECT 1 FROM assertion_versions p WHERE p.assertion_id=v.assertion_id AND p.version=v.parent_version)))
 AND ((v.status='proposed' AND v.accepted_by IS NULL AND v.accepted_at IS NULL) OR (v.status='accepted' AND length(CAST(v.accepted_by AS BLOB)) BETWEEN 1 AND 512 AND v.accepted_at>0)) AND v.created_at>0
 AND EXISTS(SELECT 1 FROM assertions a JOIN evidence_records f ON f.evidence_id=a.assertion_id JOIN evidence_records e ON e.evidence_id=v.evidence_id JOIN assertion_versions h ON h.assertion_id=a.assertion_id AND h.version=a.current_version JOIN evidence_records d ON d.evidence_id=h.evidence_id WHERE a.assertion_id=v.assertion_id AND a.current_version>=v.version AND a.current_version<=1024 AND e.trusted_source=a.source_namespace AND f.trusted_source=a.source_namespace AND d.trusted_source=a.source_namespace AND e.memberships=f.memberships AND d.memberships=f.memberships)
 FROM assertion_versions v WHERE v.rowid=?`, row).Scan(&size, &valid)
	if err != nil {
		return err
	}
	if size < 0 || size > 49152 {
		return domain.Fail("backpressure", "assertion version exceeds its bounded metadata budget")
	}
	if !valid {
		return domain.Fail("not_available", "assertion immutable version binding is unavailable")
	}
	var id, evidence, source, headEvidence string
	var version int64
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT v.assertion_id,v.version,v.evidence_id,a.source_namespace,h.evidence_id FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN assertion_versions h ON h.assertion_id=a.assertion_id AND h.version=a.current_version WHERE v.rowid=?`, row).Scan(&id, &version, &evidence, &source, &headEvidence); err != nil {
		return err
	}
	if domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(evidence) != nil || domain.ValidateSoloID(headEvidence) != nil || !ValidIntakeNamespace(source) {
		return domain.Fail("not_available", "assertion version identity is malformed")
	}
	proof, erased, err := c.guard.erasedNote(ctx, evidence)
	if err != nil {
		return err
	}
	if !erased {
		if err = erasureIdentityAvailable(ctx, c.guard.lease.tx, "assertion", id); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, e := range []string{id, evidence, headEvidence} {
		if !seen[e] {
			if err = c.evidence(ctx, e, source); err != nil {
				return err
			}
			seen[e] = true
		}
	}
	// Only after every contributor is authorized may protected interpretation
	// and the accepting actor enter the digest.
	var supporting, opposing, status, interpretation string
	var parent, acceptedAt sql.NullInt64
	var acceptedBy sql.NullString
	var created int64
	if erased {
		if proof.Assertion != id || int64(proof.Version) != version {
			return soloIntegrityErasedUnavailable()
		}
		work := ctx
		redacted, _, e := erasureBasisPayloadRedaction(work, erasureBasisSQLTx{tx: c.guard.lease.tx}, "assertion", id, version)
		if e != nil || !redacted {
			return soloIntegritySafeWorkError(ctx, e, soloIntegrityErasedUnavailable())
		}
		// Marker equality was proven natively. Removed interpretation bytes are
		// never selected into Go, even as their canonical replacement marker.
		if err = c.guard.lease.tx.QueryRowContext(work, `SELECT supporting_roots,opposing_roots,parent_version,status,accepted_by,accepted_at,created_at FROM assertion_versions WHERE rowid=?`, row).Scan(&supporting, &opposing, &parent, &status, &acceptedBy, &acceptedAt, &created); err != nil {
			return err
		}
		if err = c.guard.encode([]any{"erased-version", row, id, version, evidence, supporting, opposing, parent, status, acceptedBy, acceptedAt, created, proof.Receipt}); err != nil {
			return err
		}
		c.versions++
		c.erased++
		return nil
	}
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT supporting_roots,opposing_roots,parent_version,status,interpretation,accepted_by,accepted_at,created_at FROM assertion_versions WHERE rowid=?`, row).Scan(&supporting, &opposing, &parent, &status, &interpretation, &acceptedBy, &acceptedAt, &created); err != nil {
		return err
	}
	if err = c.guard.encode([]any{"version", row, id, version, evidence, supporting, opposing, parent, status, interpretation, acceptedBy, acceptedAt, created}); err != nil {
		return err
	}
	c.versions++
	return nil
}

func (c *soloIntegrityAssertionCursor) Finalize(ctx context.Context) (result soloIntegrityContentAssertion, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityAssertionCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentAssertion, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "assertion cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentAssertion{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 2 {
		return result, domain.Fail("backpressure", "assertion inventory is incomplete")
	}
	g := c.guard
	return soloIntegrityContentAssertion{Core: g.core, Schema: g.schema.Digest, AtomSources: c.sources.Digest, AtomCopies: c.copySources.Digest, Compose: c.composition.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Assertions: c.heads, Versions: c.versions, Erased: c.erased}, nil
}
