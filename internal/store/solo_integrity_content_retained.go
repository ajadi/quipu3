package store

import (
	"context"
	"database/sql"
	"encoding/hex"

	"github.com/ajadi/quipu3/internal/domain"
)

// Retained note proof uses immutable admission bindings, never a lifecycle
// command hash as the original envelope hash. Removed envelopes are not parsed.
// State checkpoint sources have a separate authority contract.
type soloIntegrityContentRetained struct {
	Core, Schema, AtomSources, Digest string
	Epoch, Events, Outboxes, Erased   int64
}

type soloIntegrityRetainedCursor struct {
	base   *soloIntegrityIntakeCursor
	note   *soloIntegrityRetainedNote
	erased int64
}

// Pending metadata is bounded by the 1024-version contract. Every history
// identity consumes the same per-Step budget as an event or outbox identity.
type soloIntegrityRetainedNote struct {
	row                                               int64
	id, source, event, fingerprint, scopes, assertion string
	occurred, observed                                int64
	version, current                                  int
	lifecycle                                         knowledgeSource
	history                                           []string
	seen                                              map[string]bool
}

func (s *Store) beginSoloIntegrityContentRetained(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegrityRetainedCursor, error) {
	b, err := s.beginSoloIntegrityContentIntake(ctx, atoms)
	if err != nil {
		return nil, err
	}
	if err = b.guard.encode("solo-content-retained-notes/v2"); err != nil {
		return nil, b.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return &soloIntegrityRetainedCursor{base: b}, nil
}

func (c *soloIntegrityRetainedCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.base == nil || c.base.guard == nil {
		return false, domain.Fail("not_available", "retained cursor is missing")
	}
	b := c.base
	defer func() {
		if err != nil {
			done = false
			err = b.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = b.fence(work); err != nil {
		return false, err
	}
	for n := 0; n < 64 && b.phase < 2; n++ {
		if c.note != nil {
			if err = c.history(work); err != nil {
				return false, err
			}
			if err = b.fence(work); err != nil {
				return false, err
			}
			continue
		}
		var row int64
		query := `SELECT rowid FROM intake_events WHERE payload_state='receipt' AND (? OR rowid>?) ORDER BY rowid LIMIT 1`
		if b.phase == 1 {
			query = `SELECT o.rowid FROM intake_outbox o JOIN intake_events e ON e.receipt_id=o.receipt_id WHERE e.payload_state='receipt' AND (? OR o.rowid>?) ORDER BY o.rowid LIMIT 1`
		}
		err = b.guard.lease.tx.QueryRowContext(work, query, b.first, b.last).Scan(&row)
		if err == sql.ErrNoRows {
			err = nil
			b.phase++
			b.last = 0
			b.first = true
			n--
			continue
		}
		if err != nil {
			return false, err
		}
		if row <= 0 {
			return false, domain.Fail("not_available", "retained source identity is malformed")
		}
		if b.phase == 0 {
			err = c.event(work, row)
		} else {
			err = b.outbox(work, row)
		}
		if err != nil {
			return false, err
		}
		b.last = row
		b.first = false
		if err = b.fence(work); err != nil {
			return false, err
		}
	}
	return b.phase == 2, nil
}

func (c *soloIntegrityRetainedCursor) event(ctx context.Context, row int64) error {
	g := c.base.guard
	var erasedID string
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id FROM intake_events WHERE rowid=? AND typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36`, row).Scan(&erasedID); err != nil {
		if err == sql.ErrNoRows {
			return soloIntegrityErasedUnavailable()
		}
		return err
	}
	if proof, erased, err := g.erasedNote(ctx, erasedID); err != nil {
		return err
	} else if erased {
		var item any = []any{"erased-note", row, proof}
		if proof.kind != "client.note/2" {
			item = []any{"erased-intake/v1", row, proof.kind, proof}
		}
		if err = g.encode(item); err != nil {
			return err
		}
		c.base.events++
		c.erased++
		return nil
	}
	// Every predicate here is scalar. No envelope, actor, interpretation or
	// provenance body reaches the driver until current authority is established.
	var valid bool
	err := g.lease.tx.QueryRowContext(ctx, `SELECT e.event_type='client.note/2' AND e.payload_state='receipt'
AND length(CAST(e.receipt_id AS BLOB))=36 AND length(CAST(e.source_namespace AS BLOB)) BETWEEN 1 AND 512
AND length(CAST(e.event_id AS BLOB)) BETWEEN 1 AND 512 AND length(CAST(e.scopes AS BLOB)) BETWEEN 2 AND 16384
AND length(e.fingerprint)=64 AND e.fingerprint NOT GLOB '*[^0-9a-f]*' AND e.occurred_at>0 AND e.observed_at>0
AND (e.correlation_id IS NULL OR length(CAST(e.correlation_id AS BLOB))<=512)
AND (e.causation_id IS NULL OR length(CAST(e.causation_id AS BLOB))<=512)
AND EXISTS(SELECT 1 FROM memory_ingest_bindings m WHERE m.receipt_id=e.receipt_id AND m.fingerprint=e.fingerprint AND m.source_namespace=e.source_namespace AND m.memberships=e.scopes AND m.admitted_at=e.observed_at)
AND EXISTS(SELECT 1 FROM evidence_records d WHERE d.evidence_id=e.receipt_id AND d.evidence_version=1 AND d.trusted_source=e.source_namespace AND d.memberships=e.scopes AND d.occurred_at=e.occurred_at AND d.observed_at=e.observed_at)
AND (SELECT count(*) FROM intake_outbox o WHERE o.receipt_id=e.receipt_id)=2
AND NOT EXISTS(SELECT 1 FROM intake_outbox o WHERE o.receipt_id=e.receipt_id AND (o.sequence!=e.rowid OR o.consumer NOT IN ('memory_policy','state') OR o.delivered_at IS NULL OR o.delivered_at<=0 OR o.leased_until IS NOT NULL))
AND NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=e.receipt_id)
AND NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=e.receipt_id)
FROM intake_events e WHERE e.rowid=?`, row).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "retained note lacks immutable original admission proof")
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e WHERE e.rowid=? `+erasureIntakeAvailableSQL+`)`, row).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "retained source is erased")
	}
	var id, source, event, fingerprint, rawScopes string
	var occurred, observed int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id,source_namespace,event_id,fingerprint,scopes,occurred_at,observed_at FROM intake_events WHERE rowid=?`, row).Scan(&id, &source, &event, &fingerprint, &rawScopes, &occurred, &observed); err != nil {
		return err
	}
	if domain.ValidateSoloID(id) != nil {
		return domain.Fail("not_available", "retained evidence identity is invalid")
	}
	_, err = knowledgeScopes(rawScopes)
	if err != nil {
		return err
	}
	var assertion string
	var version int
	// A source must have one immutable assertion-version binding, a complete
	// bounded parent chain and canonical evidence roots throughout that chain.
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(min(length(CAST(v.assertion_id AS BLOB))=36 AND v.version BETWEEN 1 AND 1024),0) FROM assertion_versions v WHERE v.evidence_id=?`, id).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "retained assertion binding is ambiguous")
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT assertion_id,version FROM assertion_versions WHERE evidence_id=?`, id).Scan(&assertion, &version); err != nil {
		return err
	}
	if domain.ValidateSoloID(assertion) != nil {
		return domain.Fail("not_available", "retained assertion identity is invalid")
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM assertions a WHERE a.assertion_id=? AND a.source_namespace=? AND a.current_version BETWEEN ? AND 1024
AND (SELECT count(*) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=a.current_version
AND NOT EXISTS(SELECT 1 FROM assertion_versions v LEFT JOIN evidence_records d ON d.evidence_id=v.evidence_id WHERE v.assertion_id=a.assertion_id AND (v.version NOT BETWEEN 1 AND a.current_version OR length(CAST(v.evidence_id AS BLOB))!=36 OR d.evidence_id IS NULL OR d.evidence_version!=1 OR d.trusted_source!=a.source_namespace OR d.memberships!=? OR v.supporting_roots!=json_array(json_object('evidence_id',v.evidence_id,'version',1)) OR v.opposing_roots!='[]' OR (v.version=1 AND (v.parent_version IS NOT NULL OR v.evidence_id!=a.assertion_id)) OR (v.version>1 AND v.parent_version IS NOT v.version-1))))`, assertion, source, version, rawScopes).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "retained assertion history is incomplete or unbound")
	}
	if err = erasureIdentityAvailable(ctx, g.lease.tx, "assertion", assertion); err != nil {
		return err
	}
	var current int
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=? AND current_version BETWEEN 1 AND 1024`, assertion).Scan(&current); err != nil {
		return err
	}
	// Bound every lifecycle scalar before sourceLifecycleMetadata hydrates it.
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM (
SELECT receipt_id,assertion_id,evidence_id,reason,policy_id,integrity_reference,principal,command_id,command_fingerprint FROM source_lifecycle_receipts WHERE assertion_id=? AND assertion_version=?
UNION ALL SELECT receipt_id,assertion_id,evidence_id,reason,policy_id,integrity_reference,principal,command_id,command_fingerprint FROM source_retention_receipts WHERE assertion_id=? AND assertion_version=?
) WHERE length(CAST(receipt_id AS BLOB))!=36 OR length(CAST(assertion_id AS BLOB))!=36 OR length(CAST(evidence_id AS BLOB))!=36 OR length(CAST(reason AS BLOB))>128 OR length(CAST(policy_id AS BLOB))>128 OR length(CAST(integrity_reference AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(command_fingerprint AS BLOB))!=64)`, assertion, version, assertion, version).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return domain.Fail("not_available", "retained lifecycle metadata exceeds its bounds")
	}
	ks := knowledgeSource{ref: domain.KnowledgeSource{AssertionID: assertion, Version: version}, evidence: id}
	if err = sourceLifecycleMetadata(ctx, g.lease.tx, &ks); err != nil {
		return err
	}
	if ks.retention == nil || ks.retention.EvidenceID != id || ks.retention.AssertionID != assertion || ks.retention.AssertionVersion != version {
		return domain.Fail("not_available", "retained lifecycle receipt is unbound")
	}
	c.note = &soloIntegrityRetainedNote{row: row, id: id, source: source, event: event, fingerprint: fingerprint, scopes: rawScopes, occurred: occurred, observed: observed, assertion: assertion, version: version, current: current, lifecycle: ks, seen: make(map[string]bool)}
	return nil
}

func (c *soloIntegrityRetainedCursor) history(ctx context.Context) error {
	b, g, n := c.base, c.base.guard, c.note
	if n == nil || len(n.history) >= n.current || n.current < 1 || n.current > 1024 {
		return domain.Fail("not_available", "retained history cursor is invalid")
	}
	version := len(n.history) + 1
	var id string
	// Read just one bounded identity. The complete scalar chain predicate was
	// checked before this cursor was armed; its pinned fence prevents drift.
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT evidence_id FROM assertion_versions WHERE assertion_id=? AND version=? AND length(CAST(evidence_id AS BLOB))=36`, n.assertion, version).Scan(&id); err != nil {
		return err
	}
	if domain.ValidateSoloID(id) != nil {
		return domain.Fail("not_available", "retained history evidence identity is invalid")
	}
	if !n.seen[id] {
		if err := b.authority(ctx, id, n.scopes); err != nil {
			return err
		}
		n.seen[id] = true
	}
	n.history = append(n.history, id)
	if len(n.history) < n.current {
		return nil
	}
	if err := b.attribution(ctx, n.id, n.source, n.scopes, "client.note/2"); err != nil {
		return err
	}
	// No retained marker or digest is consulted until every history
	// contributor has current GET/HISTORY permission and an erasure check.
	if err := sourceLifecyclePayloadProof(ctx, g.lease.tx, knowledgeMetadata{sources: []knowledgeSource{n.lifecycle}}); err != nil {
		return err
	}
	if err := g.encode([]any{"retained-note", n.row, n.id, n.source, n.event, n.fingerprint, n.scopes, n.occurred, n.observed, n.assertion, n.version, n.history, n.lifecycle.retention}); err != nil {
		return err
	}
	b.events++
	c.note = nil
	return nil
}

func (c *soloIntegrityRetainedCursor) Finalize(ctx context.Context) (soloIntegrityContentRetained, error) {
	if c == nil || c.base == nil || c.note != nil {
		return soloIntegrityContentRetained{}, domain.Fail("not_available", "retained cursor is missing")
	}
	r, err := c.base.Finalize(ctx)
	if err != nil {
		return soloIntegrityContentRetained{}, err
	}
	return soloIntegrityContentRetained{Core: r.Core, Schema: r.Schema, AtomSources: r.AtomSources, Digest: hex.EncodeToString(c.base.guard.digest.Sum(nil)), Epoch: r.Epoch, Events: r.Events, Outboxes: r.Outboxes, Erased: c.erased}, nil
}
