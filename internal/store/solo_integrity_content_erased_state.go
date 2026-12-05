package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

// Supported erased State shape (solo-operations-v1, "Supported stores"): one
// source-root receipt whose root is the single applied, accepted state.change
// of a new entity. Its only State edges are root evidence -> effect, root
// evidence -> projection and the one sealed effect -> projection edge. It has
// one operational projection copy and one redaction, no other transition
// of that entity, no retained view/checkpoint, compensation or client
// attribution. `r` is the erasure_receipts row; the predicate is scalar only.
const soloIntegrityErasedStateShapeSQL = `r.target_count=1 AND EXISTS(SELECT 1 FROM erasure_source_roots s
 JOIN intake_events e ON e.receipt_id=s.source_receipt_id
 JOIN state_effects x ON x.receipt_id=e.receipt_id AND x.sequence=e.rowid
 JOIN state_intake_identities i ON i.receipt_id=e.receipt_id AND i.sequence=e.rowid
 WHERE s.receipt_id=r.receipt_id AND e.event_type='state.change/1' AND e.payload_state='receipt' AND x.outcome='accepted'
 AND x.project_scope=i.project_scope AND x.kind=i.kind AND x.entity_id=i.entity_id AND x.revision=i.revision
 AND (SELECT count(*) FROM state_authority a WHERE a.receipt_id=e.receipt_id)=1
 AND (SELECT count(*) FROM state_intake_identities j WHERE j.project_scope=i.project_scope AND j.kind=i.kind AND j.entity_id=i.entity_id)=1
 AND (SELECT count(*) FROM state_effects y WHERE y.project_scope=x.project_scope AND y.kind=x.kind AND y.entity_id=x.entity_id)=1
 AND (SELECT count(*) FROM state_effects y WHERE y.receipt_id=e.receipt_id)=1
 AND NOT EXISTS(SELECT 1 FROM client_attribution c WHERE c.receipt_id=e.receipt_id)
 AND NOT EXISTS(SELECT 1 FROM state_retention_views v WHERE v.project_scope=x.project_scope AND v.kind=x.kind AND v.entity_id=x.entity_id)
 AND (SELECT count(*) FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='state_effect' AND o.object_id=e.receipt_id AND o.object_revision=x.sequence)=1
 AND (SELECT count(*) FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='state_effect')=1
 AND (SELECT count(*) FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind='state_projection' AND o.object_revision=x.revision)=1
 AND (SELECT count(*) FROM erasure_objects o WHERE o.receipt_id=r.receipt_id AND o.object_kind NOT IN ('source','evidence','assertion','state_effect','state_projection'))=0
 AND (SELECT count(*) FROM erasure_edges g WHERE g.receipt_id=r.receipt_id AND g.parent_kind='state_effect' AND g.parent_id=e.receipt_id AND g.parent_revision=x.sequence AND g.child_kind='state_projection')=1
 AND (SELECT count(*) FROM erasure_edges g WHERE g.receipt_id=r.receipt_id AND g.parent_kind='evidence' AND g.parent_id=e.receipt_id AND g.parent_revision=1 AND g.child_kind IN ('state_effect','state_projection'))=2
 AND (SELECT count(*) FROM erasure_edges g WHERE g.receipt_id=r.receipt_id AND (g.parent_kind IN ('state_effect','state_projection') OR g.child_kind IN ('state_effect','state_projection')))=3
 AND (SELECT count(*) FROM erasure_operational_copies c WHERE c.receipt_id=r.receipt_id)=1
 AND (SELECT count(*) FROM erasure_operational_redactions m WHERE m.receipt_id=r.receipt_id AND m.object_kind='state_projection' AND m.copy_kind='state_projection')=1
 AND (SELECT count(*) FROM erasure_operational_redactions m WHERE m.receipt_id=r.receipt_id)=1)`

// soloIntegrityErasedStateRootSQL selects receipts whose root is any State
// event; each must match the exact shape above or be refused by name.
const soloIntegrityErasedStateRootSQL = `EXISTS(SELECT 1 FROM erasure_source_roots s JOIN intake_events e ON e.receipt_id=s.source_receipt_id
 WHERE s.receipt_id=r.receipt_id AND (e.event_type IN ('state.change/1','state.compensation/1')
 OR EXISTS(SELECT 1 FROM state_authority a WHERE a.receipt_id=e.receipt_id)))`

func soloIntegrityErasedStateUnsupported() error {
	return domain.Fail("not_available", "integrity.start does not yet support this erased state shape")
}

// Proof-level refusal: retained metadata, seals or the redacted copy differ.
func soloIntegrityErasedStateUnproved() error {
	return domain.Fail("not_available", "erased state metadata or redacted projection copy is unproved")
}

// soloIntegrityErasedStateGate refuses, before any write, any erased State
// root outside the supported shape, any store-wide compensation event beside an
// erased State root, and any operational redaction not exclusively owned by a
// supported State receipt. It is a named early check, not copy authority.
func soloIntegrityErasedStateGate(ctx context.Context, tx *sql.Tx) error {
	var unsupported bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts r WHERE `+soloIntegrityErasedStateRootSQL+` AND NOT (`+soloIntegrityErasedStateShapeSQL+`))
 OR (EXISTS(SELECT 1 FROM erasure_receipts r WHERE `+soloIntegrityErasedStateRootSQL+`) AND EXISTS(SELECT 1 FROM intake_events WHERE event_type='state.compensation/1'))
 OR (SELECT count(*) FROM erasure_operational_redactions)!=(SELECT count(*) FROM erasure_receipts r WHERE `+soloIntegrityErasedStateRootSQL+` AND `+soloIntegrityErasedStateShapeSQL+`)`).Scan(&unsupported); err != nil {
		return err
	}
	if unsupported {
		return soloIntegrityErasedStateUnsupported()
	}
	return nil
}

// The sealed projection image of erasure_operational.go; field order is the
// binding's canonical JSON order.
type soloIntegrityErasedStateImage struct {
	Project, Kind, Entity     string
	Revision, Source, Updated int64
}

// soloIntegrityErasedState is retained, sealed metadata of one supported erased
// State root: never its removed status/detail or original producer provenance.
// Effect and Image are bound by erasure-object hashes; the authority principal,
// policy epoch, admission time, event identity/time/correlation and checkpoint
// cursor are unsealed and are only bounded and cross-checked for equality.
type soloIntegrityErasedState struct {
	Erasure, Root, Projection string
	Effect                    erasureStateMetadata
	Image                     soloIntegrityErasedStateImage
	Bytes, Redacted           int64
}

func (v soloIntegrityErasedState) key() stateKey {
	return stateKey{v.Image.Project, v.Image.Kind, v.Image.Entity}
}

// soloIntegrityErasedStateFor authenticates one erased State root from
// retained metadata. Only scalar predicates precede each string read; native
// SQL compares the projection with its marker, so no body reaches Go. A root
// that is not a State erasure returns erased=false; any partial, forged or
// unsupported State erasure is an error, never a fallback.
func soloIntegrityErasedStateFor(ctx context.Context, tx *sql.Tx, root string) (v soloIntegrityErasedState, erased bool, err error) {
	if tx == nil || domain.ValidateSoloID(root) != nil {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	var state, held bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=?1 AND event_type IN ('state.change/1','state.compensation/1'))
 OR EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=?1) OR EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=?1)
 OR EXISTS(SELECT 1 FROM state_intake_identities WHERE receipt_id=?1),
 EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=?1) OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_id=?1)`, root).Scan(&state, &held); err != nil {
		return v, false, err
	}
	if !state || !held {
		return v, false, soloIntegrityContextError(ctx)
	}
	var count int
	var bounded bool
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(typeof(r.receipt_id)='text' AND length(CAST(r.receipt_id AS BLOB))=36 AND `+soloIntegrityErasedStateShapeSQL+`),0)
 FROM erasure_receipts r JOIN erasure_source_roots s ON s.receipt_id=r.receipt_id WHERE s.source_receipt_id=?`, root).Scan(&count, &bounded); err != nil {
		return v, false, err
	}
	if count != 1 || !bounded {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	v.Root = root
	var recorded int64
	if err = tx.QueryRowContext(ctx, `SELECT r.receipt_id,r.recorded_at FROM erasure_receipts r JOIN erasure_source_roots s ON s.receipt_id=r.receipt_id WHERE s.source_receipt_id=?`, root).Scan(&v.Erasure, &recorded); err != nil {
		return v, false, err
	}
	if domain.ValidateSoloID(v.Erasure) != nil || recorded <= 0 {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	// Bound every retained State string before it is selected.
	if err = tx.QueryRowContext(ctx, `SELECT typeof(x.sequence)='integer' AND typeof(x.revision)='integer' AND typeof(x.decided_at)='integer' AND x.decided_at>0
 AND length(CAST(x.project_scope AS BLOB)) BETWEEN 9 AND 136 AND length(CAST(x.kind AS BLOB)) BETWEEN 4 AND 10
 AND length(CAST(x.entity_id AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(x.outcome AS BLOB)) BETWEEN 5 AND 12
 AND length(x.fingerprint)=64 AND x.fingerprint NOT GLOB '*[^0-9a-f]*'
 AND length(CAST(a.principal AS BLOB)) BETWEEN 1 AND 256 AND typeof(a.policy_epoch)='integer' AND a.policy_epoch>0
 AND a.fingerprint=x.fingerprint AND a.project_scope=x.project_scope AND a.admitted_at=e.observed_at AND e.observed_at>0
 AND e.fingerprint=x.fingerprint AND e.rowid=x.sequence AND e.scopes=json_array(x.project_scope)
 AND typeof(p.revision)='integer' AND typeof(p.source_sequence)='integer' AND typeof(p.updated_at)='integer'
 AND p.revision=x.revision AND p.source_sequence=x.sequence AND p.updated_at>0
 FROM state_effects x JOIN state_authority a ON a.receipt_id=x.receipt_id JOIN intake_events e ON e.receipt_id=x.receipt_id
 JOIN state_projection p ON p.project_scope=x.project_scope AND p.kind=x.kind AND p.entity_id=x.entity_id
 WHERE x.receipt_id=?`, root).Scan(&bounded); err != nil {
		if err == sql.ErrNoRows {
			return v, false, soloIntegrityErasedStateUnproved()
		}
		return v, false, err
	}
	if !bounded {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	m := &v.Effect
	if err = tx.QueryRowContext(ctx, `SELECT sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at FROM state_effects WHERE receipt_id=?`, root).
		Scan(&m.Sequence, &m.Receipt, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Outcome, &m.Fingerprint, &m.Decided); err != nil {
		return v, false, err
	}
	identity, err := stateIntakeIdentity(ctx, tx, root)
	if err != nil {
		return v, false, err
	}
	if m.Receipt != root || m.Outcome != "accepted" || identity.Sequence != m.Sequence || identity.Fingerprint != m.Fingerprint ||
		identity.Project != m.Project || identity.Kind != m.Kind || identity.Entity != m.Entity || identity.Revision != m.Revision {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	if err = tx.QueryRowContext(ctx, `SELECT updated_at FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, m.Project, m.Kind, m.Entity).Scan(&v.Image.Updated); err != nil {
		return v, false, err
	}
	v.Image.Project, v.Image.Kind, v.Image.Entity, v.Image.Revision, v.Image.Source = m.Project, m.Kind, m.Entity, m.Revision, m.Sequence
	v.Projection = erasureStateID(m.Project, m.Kind, m.Entity)
	for _, object := range []struct {
		key     erasureObjectKey
		binding any
	}{{erasureObjectKey{"state_effect", root, m.Sequence}, *m}, {erasureObjectKey{"state_projection", v.Projection, m.Revision}, v.Image}} {
		raw, e := json.Marshal(struct {
			Object  erasureObjectKey `json:"object"`
			Binding any              `json:"binding"`
		}{object.key, object.binding})
		if e != nil {
			return v, false, e
		}
		var matched bool
		if err = tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(min(binding_hash=?),0) FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?`,
			knowledgeHash(raw), v.Erasure, object.key.Kind, object.key.ID, object.key.Revision).Scan(&matched); err != nil {
			return v, false, err
		}
		if !matched {
			return v, false, soloIntegrityErasedStateUnproved()
		}
	}
	// The operational view joins through edges; exactly one row must name this
	// projection copy, and its single redaction must be the stored native marker.
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM erasure_operational_copies c WHERE c.receipt_id=?1 AND c.object_kind='state_projection' AND c.object_id=?2
   AND c.object_revision=?3 AND c.copy_kind='state_projection' AND c.copy_id=?2 AND c.copy_revision=?3 AND c.project_scope=?4 AND c.entity_kind=?5 AND c.entity_id=?6)=1
 AND (SELECT count(*) FROM erasure_operational_copies c WHERE c.receipt_id=?1)=1
 AND (SELECT count(*) FROM erasure_operational_redactions m WHERE m.receipt_id=?1)=1
 AND EXISTS(SELECT 1 FROM erasure_operational_redactions m JOIN state_projection p ON p.project_scope=?4 AND p.kind=?5 AND p.entity_id=?6 AND p.revision=?3
   WHERE m.receipt_id=?1 AND m.object_kind='state_projection' AND m.object_id=?2 AND m.object_revision=?3 AND m.copy_kind='state_projection'
   AND m.copy_id=?2 AND m.copy_revision=?3 AND typeof(m.payload_bytes)='integer' AND m.payload_bytes BETWEEN 0 AND 131072
   AND typeof(m.redacted_at)='integer' AND m.redacted_at>=?7 AND m.marker IS json_object('type','quipu.erasure-redaction/1','receipt_id',?1)
   AND p.status IS m.marker AND p.detail IS m.marker)`, v.Erasure, v.Projection, m.Revision, m.Project, m.Kind, m.Entity, recorded).Scan(&bounded); err != nil {
		return v, false, err
	}
	if !bounded {
		return v, false, soloIntegrityErasedStateUnproved()
	}
	if err = tx.QueryRowContext(ctx, `SELECT payload_bytes,redacted_at FROM erasure_operational_redactions WHERE receipt_id=?`, v.Erasure).Scan(&v.Bytes, &v.Redacted); err != nil {
		return v, false, err
	}
	if err = soloIntegrityErasedReceiptReady(ctx, tx, v.Erasure); err != nil {
		return v, false, err
	}
	return v, true, soloIntegrityContextError(ctx)
}

// erasedStateAccess requires the caller's current per-project State GET and
// HISTORY in addition to the evidence-provenance checks of erasedNote.
func (g *soloIntegrityAtomSourceCursor) erasedStateAccess(ctx context.Context, project string) error {
	if g.owner.kind == "client" && project != g.owner.selector.CurrentProject {
		return soloIntegrityErasedStateUnsupported()
	}
	for _, op := range []string{"get", "history"} {
		now := soloAuthorityNow(ctx)
		access, err := stateAccess(ctx, g.lease.tx, g.store, g.owner.principal, project, op, now)
		if err != nil {
			return err
		}
		if access == nil || access.decision.Epoch != g.owner.epoch || !access.decision.ExpiresAt.After(now) {
			return erasureNotFound()
		}
		if err = g.lease.narrowExpiry(access.decision.ExpiresAt); err != nil {
			return err
		}

	}
	return g.fence(ctx)
}

// erasedEvent consumes one erased state.change intake row. It never selects an
// envelope or replays the removed transition: erasedNote proves the source
// chain and markers, the sealed effect/projection image binds the State
// metadata, and the projection is later required to be exactly the redacted copy.
func (c *soloIntegrityStateCursor) erasedEvent(ctx context.Context, row int64) error {
	g := c.intake.guard
	if row != c.replayedThrough+1 {
		return stateRetentionUnavailable()
	}
	var id string
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id FROM intake_events WHERE rowid=? AND typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36
 AND event_type='state.change/1' AND payload_state='receipt'`, row).Scan(&id); err != nil {
		if err == sql.ErrNoRows {
			return soloIntegrityErasedStateUnproved()
		}
		return err
	}
	proof, erased, err := g.erasedNote(ctx, id)
	if err != nil {
		return err
	}
	if !erased || proof.kind != "state.change/1" {
		return soloIntegrityErasedStateUnproved()
	}
	v, erased, err := soloIntegrityErasedStateFor(ctx, g.lease.tx, id)
	if err != nil {
		return err
	}
	if !erased || v.Effect.Sequence != row || v.Erasure != proof.Receipt {
		return soloIntegrityErasedStateUnproved()
	}
	k := v.key()
	if _, ok := c.canonical[k]; ok {
		return soloIntegrityErasedStateUnproved()
	}
	if _, ok := c.erasedStates[k]; ok {
		return soloIntegrityErasedStateUnproved()
	}
	if c.erasedStates == nil {
		c.erasedStates = map[stateKey]soloIntegrityErasedState{}
	}
	c.erasedStates[k] = v
	if err = g.encode([]any{"erased-state-effect/v1", row, proof, v}); err != nil {
		return err
	}
	c.events++
	c.erased++
	return nil
}

// composedProjectionStep handles erased projection rows itself and delegates
// every other row, and the final count, to the ordinary projection proof.
// An erased row must be exactly the sealed image carrying the native marker.
func (c *soloIntegrityStateCursor) composedProjectionStep(ctx context.Context) (bool, error) {
	if len(c.erasedStates) == 0 {
		return c.projectionStep(ctx)
	}
	g := c.intake.guard
	var row int64
	err := g.lease.tx.QueryRowContext(ctx, `SELECT rowid FROM state_projection WHERE rowid>? ORDER BY rowid LIMIT 1`, c.projectionLast).Scan(&row)
	if err == sql.ErrNoRows {
		done, e := c.projectionStep(ctx)
		if e != nil || !done {
			return done, e
		}
		if len(c.erasedSeen) != len(c.erasedStates) {
			return false, soloIntegrityErasedStateUnproved()
		}
		return true, g.encode([]any{"erased-projection-end", len(c.erasedSeen)})
	}
	if err != nil {
		return false, err
	}
	var bounded bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(project_scope AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(kind AS BLOB)) BETWEEN 1 AND 64 AND length(CAST(entity_id AS BLOB)) BETWEEN 1 AND 128 FROM state_projection WHERE rowid=?`, row).Scan(&bounded); err != nil {
		return false, err
	}
	if !bounded {
		return false, stateRetentionUnavailable()
	}
	var k stateKey
	var revision, source, updated int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,updated_at FROM state_projection WHERE rowid=?`, row).Scan(&k.project, &k.kind, &k.id, &revision, &source, &updated); err != nil {
		return false, err
	}
	v, ok := c.erasedStates[k]
	if !ok {
		return c.projectionStep(ctx)
	}
	if c.erasedSeen[k] || revision != v.Image.Revision || source != v.Image.Source || updated != v.Image.Updated {
		return false, soloIntegrityErasedStateUnproved()
	}
	// Like ordinary rows bound by c.at(cursor), an erased projection must have
	// been processed by the retained State checkpoint cursor.
	cursor, _, err := stateCheckpoint(ctx, g.lease.tx)
	if err != nil {
		return false, err
	}
	if v.Image.Source > cursor || cursor > c.replayedThrough {
		return false, soloIntegrityErasedStateUnproved()
	}
	var marked bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_projection p JOIN erasure_operational_redactions m ON m.receipt_id=? AND m.copy_kind='state_projection' AND m.copy_id=? AND m.copy_revision=p.revision
 WHERE p.rowid=? AND p.status IS m.marker AND p.detail IS m.marker)`, v.Erasure, v.Projection, row).Scan(&marked); err != nil {
		return false, err
	}
	if !marked {
		return false, soloIntegrityErasedStateUnproved()
	}
	if c.erasedSeen == nil {
		c.erasedSeen = map[stateKey]bool{}
	}
	c.erasedSeen[k] = true
	c.projectionLast = row
	c.views++
	return false, g.encode([]any{"erased-projection", v.Erasure, v.Projection, v.Image})
}

// soloIntegrityReportErasedState is a metadata-only report exception: the
// artifact must hold the same supported erased State receipt, markers, sealed
// effect/projection bindings and readiness that live still holds. An artifact
// without the erasure (an original copy) returns false, so the strict live
// erasure checks still refuse it. It grants no read, restore or repair.
func soloIntegrityReportErasedState(ctx context.Context, live, artifact *sql.Tx, receipt string) (bool, error) {
	a, held, err := soloIntegrityErasedStateFor(ctx, artifact, receipt)
	if err != nil || !held {
		return false, err
	}
	l, erased, err := soloIntegrityErasedStateFor(ctx, live, receipt)
	if err != nil {
		return false, err
	}
	if !erased || a != l {
		return false, erasureNotFound()
	}
	source, err := soloIntegrityReportErasedSource(ctx, live, artifact, "evidence", receipt, 1)
	if err != nil {
		return false, err
	}
	if !source {
		return false, erasureNotFound()
	}
	return true, soloIntegrityContextError(ctx)
}
