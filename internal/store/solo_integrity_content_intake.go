package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// This proves live logical intake and outbox rows only. Erased payloads,
// compensation envelopes and consumer replay remain unavailable here.
type soloIntegrityContentIntake struct {
	Core, Schema, AtomSources, Digest string
	Epoch, Events, Outboxes, Pending  int64
}
type soloIntegrityIntakeCursor struct {
	guard, parent                   *soloIntegrityAtomSourceCursor
	sources                         soloIntegrityAtomSources
	phase                           int
	last, events, outboxes, pending int64
	first                           bool
}

func (s *Store) beginSoloIntegrityContentIntake(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegrityIntakeCursor, error) {
	if s == nil || atoms == nil || atoms.store != s {
		return nil, domain.Fail("not_available", "intake inventory requires its completed source cursor")
	}
	work := ctx
	if err := soloEvidencePolicyBounds(work, atoms.lease.tx); err != nil {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, err))
	}
	sources, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *atoms
	guard.digest = sha256.New()
	if err = guard.encode([]any{"solo-content-intake/v1", sources, guard.owner.principal, guard.owner.binding, guard.owner.kind, guard.owner.selector}); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return &soloIntegrityIntakeCursor{guard: &guard, parent: atoms, sources: sources, first: true}, nil
}

func (c *soloIntegrityIntakeCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityIntakeCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.parent == nil {
		return domain.Fail("not_available", "intake cursor is missing")
	}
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
		return domain.Fail("conflict", "intake prerequisite changed")
	}
	return nil
}
func (c *soloIntegrityIntakeCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "intake cursor is missing")
	}
	defer func() {
		if err != nil {
			done = false
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	for n := 0; n < 64 && c.phase < 2; n++ {
		var row int64
		table := "intake_events"
		if c.phase == 1 {
			table = "intake_outbox"
		}
		err = c.guard.lease.tx.QueryRowContext(work, `SELECT rowid FROM `+table+` WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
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
		if row <= 0 {
			return false, domain.Fail("not_available", "intake row identity is invalid")
		}
		if c.phase == 0 {
			err = c.event(work, row)
		} else {
			err = c.outbox(work, row)
		}
		if err != nil {
			return false, err
		}
		c.first = false
		c.last = row
		if err = c.fence(work); err != nil {
			return false, err
		}
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.phase == 2, nil
}
func (c *soloIntegrityIntakeCursor) authority(ctx context.Context, id, scopes string) error {
	g := c.guard
	if _, err := knowledgeScopes(scopes); err != nil {
		return err
	}
	if err := erasureIdentityAvailable(ctx, g.lease.tx, "evidence", id); err != nil {
		return err
	}
	for _, op := range []string{"get", "history"} {
		snap, err := g.store.provenanceSnapshot(ctx, g.lease.tx, id, scopes)
		if err != nil {
			return err
		}
		now := soloAuthorityNow(ctx)
		d, err := soloResolve(ctx, snap, soloVariantProvenance(g.store, id, scopes), g.owner.principal, &g.owner.selector, op, now, g.owner.kind == "client")
		if err != nil {
			return err
		}
		p, ok := d.Permissions[id]
		if !ok || p.ProvenanceState != "available" || len(p.Witnesses) == 0 || d.Epoch != g.owner.epoch || !d.ExpiresAt.After(now) {
			return provenanceNotFound()
		}
		if err = g.lease.narrowExpiry(d.ExpiresAt); err != nil {
			return err
		}
	}
	return g.fence(ctx)
}
func (c *soloIntegrityIntakeCursor) event(ctx context.Context, row int64) error {
	g := c.guard
	var bounded, available bool
	// Scalar predicates precede every variable-sized column, including scopes.
	err := g.lease.tx.QueryRowContext(ctx, `SELECT typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36 AND typeof(source_namespace)='text' AND length(CAST(source_namespace AS BLOB)) BETWEEN 3 AND 128 AND typeof(event_id)='text' AND length(CAST(event_id AS BLOB)) BETWEEN 1 AND 128 AND typeof(event_type)='text' AND event_type IN ('conversation.turn/1','git.commit/1','worker.result/1','filesystem.change/1','scheduler.tick/1','client.note/1','client.note/2','state.change/1') AND typeof(fingerprint)='text' AND length(CAST(fingerprint AS BLOB))=64 AND typeof(scopes)='text' AND length(CAST(scopes AS BLOB))<=65536 AND typeof(envelope)='text' AND length(CAST(envelope AS BLOB)) BETWEEN 2 AND 65536 AND (correlation_id IS NULL OR length(CAST(correlation_id AS BLOB)) BETWEEN 1 AND 128) AND (causation_id IS NULL OR length(CAST(causation_id AS BLOB)) BETWEEN 1 AND 128) AND payload_state IN ('original','receipt'),EXISTS(SELECT 1 FROM intake_events e WHERE e.rowid=? `+erasureIntakeAvailableSQL+`) FROM intake_events WHERE rowid=?`, row, row).Scan(&bounded, &available)
	if err != nil {
		return err
	}
	if !bounded || !available {
		return domain.Fail("not_available", "intake metadata or live source is unavailable")
	}
	var id, source, eventID, kind, fingerprint, scopes, state string
	var occurred, observed int64
	var correlation, causation sql.NullString
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id,source_namespace,event_id,event_type,fingerprint,scopes,payload_state,occurred_at,observed_at,correlation_id,causation_id FROM intake_events WHERE rowid=?`, row).Scan(&id, &source, &eventID, &kind, &fingerprint, &scopes, &state, &occurred, &observed, &correlation, &causation); err != nil {
		return err
	}
	if domain.ValidateSoloID(id) != nil || !ValidIntakeNamespace(source) || !validSHA256(fingerprint) || observed <= 0 {
		return domain.Fail("not_available", "intake identity is malformed")
	}
	var binding bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=? AND evidence_version=1 AND trusted_source=? AND memberships=? AND occurred_at=? AND observed_at=?), (SELECT count(*) FROM intake_outbox WHERE receipt_id=?)=2`, id, source, scopes, occurred, observed, id).Scan(&binding, &bounded); err != nil {
		return err
	}
	if !binding || !bounded {
		return domain.Fail("not_available", "intake immutable source or consumer binding is unavailable")
	}
	if err = c.authority(ctx, id, scopes); err != nil {
		return err
	}
	if err = c.attribution(ctx, id, source, scopes, kind); err != nil {
		return err
	}
	if kind == "state.compensation/1" {
		return domain.Fail("not_available", "intake compensation source requires retained command proof")
	}
	var envelope string
	if state != "original" {
		return domain.Fail("not_available", "intake retained marker requires original history and checkpoint proof")
	}
	{
		if kind == "state.change/1" {
			if err = c.stateMetadata(ctx, id, row); err != nil {
				return err
			}
		}
		// No body is selected until source get/history and erasure gates succeed.
		if err = g.fence(ctx); err != nil {
			return err
		}
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=?`, row).Scan(&envelope); err != nil {
			return err
		}
		p, e := intake.Parse([]byte(envelope))
		if e != nil {
			return e
		}
		if p.Fingerprint != fingerprint || p.Envelope.EventID != eventID || p.Envelope.EventType != kind || p.OccurredAt.UnixMicro() != occurred || p.Envelope.CorrelationID != correlation.String || p.Envelope.CausationID != causation.String {
			return domain.Fail("not_available", "intake canonical envelope is unbound")
		}
		if p.ProjectScope() != "" {
			var exact bool
			if e = g.lease.tx.QueryRowContext(ctx, `SELECT ?=json_array(?)`, scopes, p.ProjectScope()).Scan(&exact); e != nil {
				return e
			}
			if !exact {
				return domain.Fail("not_available", "intake project scope changed")
			}
		}
		if kind == "state.change/1" {
			if e = c.stateIdentity(ctx, id, row, p); e != nil {
				return e
			}
		}
	}
	if causation.Valid {
		var linked bool
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events WHERE source_namespace=? AND event_id=? AND rowid<?)`, source, causation.String, row).Scan(&linked); err != nil {
			return err
		}
		if !linked {
			return domain.Fail("not_available", "intake causation is unbound")
		}
	}
	if err = g.encode([]any{"event", row, id, source, eventID, kind, fingerprint, scopes, state, occurred, observed, correlation, causation, envelope}); err != nil {
		return err
	}
	c.events++
	return nil
}
func (c *soloIntegrityIntakeCursor) attribution(ctx context.Context, id, source, scopes, kind string) error {
	var count int
	var valid bool
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(length(CAST(grant_id AS BLOB))=36 AND length(CAST(client_id AS BLOB)) BETWEEN 1 AND 32 AND length(CAST(owner_principal AS BLOB)) BETWEEN 1 AND 512 AND length(CAST(project_scope AS BLOB)) BETWEEN 9 AND 256 AND action=CASE ? WHEN 'state.change/1' THEN 'state' WHEN 'worker.result/1' THEN 'result' ELSE 'intake' END AND grant_revision>0 AND policy_revision>0 AND policy_epoch>0 AND admitted_at>0 AND ?='client:'||grant_id AND ?=json_array(project_scope)),1) FROM client_attribution WHERE receipt_id=?`, kind, source, scopes, id).Scan(&count, &valid)
	if err != nil {
		return err
	}
	wantCount := 0
	if strings.HasPrefix(source, "client:") {
		wantCount = 1
	}
	if !valid || count != wantCount {
		return domain.Fail("not_available", "intake client attribution is unbound")
	}
	return nil
}

// State admission metadata is authenticated without selecting the envelope or
// original principal. The serving caller's get/history checks already passed;
// the historical author identity does not grant current read authority.
func (c *soloIntegrityIntakeCursor) stateMetadata(ctx context.Context, id string, row int64) error {
	var bound bool
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_intake_identities m JOIN state_authority a ON a.receipt_id=m.receipt_id JOIN intake_events e ON e.receipt_id=m.receipt_id WHERE m.receipt_id=? AND m.sequence=? AND length(CAST(m.project_scope AS BLOB)) BETWEEN 9 AND 136 AND m.kind IN ('project','task','execution','endpoint','hypothesis') AND length(CAST(m.entity_id AS BLOB)) BETWEEN 1 AND 128 AND m.revision BETWEEN 1 AND 2147483647 AND m.fingerprint=e.fingerprint AND a.fingerprint=e.fingerprint AND a.project_scope=m.project_scope AND e.scopes=json_array(m.project_scope) AND a.admitted_at=e.observed_at AND a.policy_epoch>0 AND length(CAST(a.principal AS BLOB)) BETWEEN 1 AND 256)`, id, row).Scan(&bound)
	if err != nil {
		return err
	}
	if !bound {
		return domain.Fail("not_available", "intake state admission metadata is unbound")
	}
	return nil
}
func (c *soloIntegrityIntakeCursor) stateIdentity(ctx context.Context, id string, row int64, p intake.Parsed) error {
	v, err := intake.StatePayload(p)
	if err != nil {
		return err
	}
	var bound bool
	err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_intake_identities m JOIN state_authority a ON a.receipt_id=m.receipt_id JOIN intake_events e ON e.receipt_id=m.receipt_id WHERE m.receipt_id=? AND m.sequence=? AND m.project_scope=? AND m.kind=? AND m.entity_id=? AND m.revision=? AND m.fingerprint=e.fingerprint AND a.fingerprint=e.fingerprint AND a.project_scope=m.project_scope AND a.admitted_at=e.observed_at AND a.policy_epoch>0 AND length(CAST(a.principal AS BLOB)) BETWEEN 1 AND 256)`, id, row, p.ProjectScope(), v.Kind, v.EntityID, v.Revision).Scan(&bound)
	if err != nil {
		return err
	}
	if !bound {
		return domain.Fail("not_available", "intake state identity is unbound")
	}
	return nil
}
func (c *soloIntegrityIntakeCursor) outbox(ctx context.Context, row int64) error {
	g := c.guard
	var bounded, linked bool
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36 AND consumer IN ('memory_policy','state') AND sequence>0 AND attempts>=0 AND (leased_until IS NULL OR leased_until>0) AND (delivered_at IS NULL OR (delivered_at>0 AND leased_until IS NULL)),EXISTS(SELECT 1 FROM intake_events e WHERE e.receipt_id=o.receipt_id AND e.rowid=o.sequence) FROM intake_outbox o WHERE rowid=?`, row).Scan(&bounded, &linked); err != nil {
		return err
	}
	var id, consumer string
	var seq, attempts int64
	var lease, delivered sql.NullInt64
	var parent bool
	if !bounded || !linked {
		return domain.Fail("not_available", "intake outbox metadata or parent is malformed")
	}
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id,consumer,sequence,attempts,leased_until,delivered_at,EXISTS(SELECT 1 FROM intake_events e WHERE e.receipt_id=o.receipt_id AND e.rowid=o.sequence) FROM intake_outbox o WHERE rowid=?`, row).Scan(&id, &consumer, &seq, &attempts, &lease, &delivered, &parent); err != nil {
		return err
	}
	if !parent || domain.ValidateSoloID(id) != nil {
		return domain.Fail("not_available", "orphan intake outbox is unaccounted")
	}
	if err := g.encode([]any{"outbox", row, id, consumer, seq, attempts, lease, delivered}); err != nil {
		return err
	}
	c.outboxes++
	if !delivered.Valid {
		c.pending++
	}
	return nil
}
func (c *soloIntegrityIntakeCursor) Finalize(ctx context.Context) (result soloIntegrityContentIntake, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityIntakeCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentIntake, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "intake cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentIntake{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if c.phase != 2 {
		return result, domain.Fail("backpressure", "intake inventory is incomplete")
	}
	return soloIntegrityContentIntake{Core: c.guard.core, Schema: c.guard.schema.Digest, AtomSources: c.sources.Digest, Digest: hex.EncodeToString(c.guard.digest.Sum(nil)), Epoch: c.guard.owner.epoch, Events: c.events, Outboxes: c.outboxes, Pending: c.pending}, nil
}
