package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This descriptor authenticates retained erasure ledger metadata only: atom
// receipts, and source-root receipts whose local cleanup finished, including
// the exact erased first State transition shape (sealed effect, projection
// image and its single operational redaction). Command
// fingerprints are retained commitments, not reconstructed request evidence.
// It does not authorize erased source bytes or a physical snapshot; the row
// proofs and catalog cross-counts bind the redaction counts below.
type soloIntegrityContentErasure struct {
	Core, Schema, Digest                                                      string
	Epoch, Receipts, Objects, Edges, Authorities, AtomRoots, GC, SequenceRows int64
	SourceRoots, PayloadRedactions                                            int64
	SourceRedactions, EvidenceRedactions, AssertionRedactions                 int64
	// Supported erased first State transitions (solo-content-erasure/v3): one
	// sealed effect, projection and operational projection redaction each.
	StateEffects, StateProjections, OperationalRedactions int64
}

type soloIntegrityErasureCursor struct {
	guard                                                              *soloIntegrityAtomSourceCursor
	current                                                            erasureOwner
	snapshot                                                           scopepolicy.Snapshot
	get, history                                                       scopepolicy.Decision
	phase                                                              int
	last, sequence                                                     int64
	receipt                                                            *domain.ErasureReceipt
	closure                                                            hash.Hash
	key                                                                erasureObjectKey
	edge                                                               erasureEdge
	count                                                              int64
	receipts, objects, edges, authorities, atomRoots, gc, sequenceRows int64
	// kind is the single root kind of the current receipt: atom or source_root.
	kind                                                      string
	sourceRoots, payloadRedactions                            int64
	sourceRedactions, evidenceRedactions, assertionRedactions int64
	// state marks a source-root receipt whose root is a State event; only the
	// exact sealed shape of soloIntegrityErasedStateFor is admitted.
	state                                                 bool
	receiptEffects, receiptProjections                    int64
	receiptEvidence, receiptAssertions                    int64
	stateEffects, stateProjections, operationalRedactions int64
	done                                                  bool
}

func (s *Store) beginSoloIntegrityContentErasure(ctx context.Context, lease *leaseTransaction, owner soloIntakeAdmission, current erasureOwner) (c *soloIntegrityErasureCursor, err error) {
	if current == nil || owner.kind != "local" || owner.principal == "" || owner.id == "" {
		return nil, erasureNotFound()
	}
	schema, err := s.soloIntegrityContentSchema(ctx, lease)
	if err != nil {
		return nil, err
	}
	guard := &soloIntegrityAtomSourceCursor{store: s, lease: lease, owner: owner, schema: schema, digest: sha256.New()}
	defer func() {
		if err != nil {
			_ = guard.reject(soloIntegrityWorkError(ctx, err))
			c = nil
		}
	}()
	work := ctx
	if err = current(work, owner.principal); err != nil {
		return nil, err
	}
	if err = soloOwnerControlBounds(work, lease.tx); err != nil {
		return nil, err
	}
	if err = owner.prepare(work, s, lease.tx); err != nil {
		return nil, err
	}
	guard.owner = owner
	var identity bool
	if err = lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_id=? AND binding_kind='local' AND project_scope=?)`, owner.id, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject).Scan(&identity); err != nil {
		return nil, err
	}
	if !identity {
		return nil, erasureNotFound()
	}
	snapshot, _, err := s.erasureAuthoritySnapshot(work, lease.tx)
	if err != nil {
		return nil, err
	}
	if snapshot.Epoch != owner.epoch {
		return nil, erasureNotFound()
	}
	get, err := soloResolve(ctx, snapshot, soloVariantErasure(s), owner.principal, &owner.selector, "get", soloAuthorityNow(ctx), false)
	if err != nil {
		return nil, err
	}
	history, err := soloResolve(ctx, snapshot, soloVariantErasure(s), owner.principal, &owner.selector, "history", soloAuthorityNow(ctx), false)
	if err != nil {
		return nil, err
	}
	for _, expiry := range []time.Time{owner.expiresAt, get.ExpiresAt, history.ExpiresAt} {
		if expiry.IsZero() {
			return nil, erasureNotFound()
		}
		if err = lease.narrowExpiry(expiry); err != nil {
			return nil, err
		}
	}
	if lease.sanitationCutoff != nil && !lease.sanitationCutoff.cap.matches(owner) {
		return nil, sanitationUnavailable()
	}
	if err = lease.tx.QueryRowContext(work, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT core_id FROM core_metadata)`).Scan(&guard.changes, &guard.cookie, &guard.core); err != nil {
		return nil, err
	}
	if guard.core != s.identity {
		return nil, erasureNotFound()
	}
	c = &soloIntegrityErasureCursor{guard: guard, current: current, snapshot: snapshot, get: get, history: history}
	if err = c.bounds(work); err != nil {
		return nil, err
	}
	if err = guard.encode([]any{"solo-content-erasure/v3", guard.core, schema, owner.principal, owner.binding, owner.selector, snapshot.Epoch}); err != nil {
		return nil, err
	}
	err = c.fence(work)
	return c, err
}

func (c *soloIntegrityErasureCursor) fence(ctx context.Context) error {
	if c == nil || c.guard == nil || c.current == nil {
		return erasureNotFound()
	}
	if err := c.current(ctx, c.guard.owner.principal); err != nil {
		return err
	}
	if err := c.guard.fence(ctx); err != nil {
		return err
	}
	return c.current(ctx, c.guard.owner.principal)
}

// Only scalar lengths and existence predicates precede retained string reads.
func (c *soloIntegrityErasureCursor) bounds(ctx context.Context) error {
	queries := []string{
		`SELECT EXISTS(SELECT 1 FROM erasure_receipts WHERE length(CAST(principal AS BLOB))>256 OR length(CAST(command_id AS BLOB))>256 OR length(CAST(policy_id AS BLOB))>256 OR length(CAST(core_id AS BLOB))>64 OR length(CAST(receipt_id AS BLOB))>64 OR length(command_fingerprint)!=64 OR length(closure_fingerprint)!=64)`,
		`SELECT EXISTS(SELECT 1 FROM erasure_objects o WHERE length(CAST(object_kind AS BLOB))>48 OR length(CAST(object_id AS BLOB))>256 OR length(binding_hash)!=64 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=o.receipt_id))`,
		`SELECT EXISTS(SELECT 1 FROM erasure_edges e WHERE length(CAST(parent_kind AS BLOB))+length(CAST(child_kind AS BLOB))>96 OR length(CAST(parent_id AS BLOB))>256 OR length(CAST(child_id AS BLOB))>256 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=e.receipt_id))`,
		`SELECT EXISTS(SELECT 1 FROM erasure_authorities a WHERE subject_kind NOT IN ('atom','evidence','assertion') OR length(CAST(subject_id AS BLOB))>256 OR length(CAST(memberships AS BLOB))>16384 OR length(binding_hash)!=64 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=a.receipt_id))`,
		`SELECT EXISTS(SELECT 1 FROM erasure_gc g WHERE length(CAST(phase AS BLOB))>16 OR length(CAST(cursor_kind AS BLOB))>48 OR length(CAST(cursor_key AS BLOB))>256 OR length(CAST(pending_reason AS BLOB))>64 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=g.receipt_id))`,
		`SELECT EXISTS(SELECT 1 FROM erasure_atom_roots a WHERE length(CAST(atom_id AS BLOB))>256 OR NOT EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=a.receipt_id AND o.object_kind='atom' AND o.object_id=a.atom_id AND o.object_revision=a.expected_revision))`,
		`SELECT EXISTS(SELECT 1 FROM erasure_source_roots s WHERE length(CAST(source_receipt_id AS BLOB))!=36 OR length(CAST(assertion_id AS BLOB))!=36 OR typeof(expected_version)!='integer' OR expected_version NOT BETWEEN 1 AND 1024 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=s.receipt_id))`,
		// Scalars only; the marker body is compared natively per row.
		`SELECT EXISTS(SELECT 1 FROM erasure_payload_redactions m WHERE length(CAST(receipt_id AS BLOB))!=36 OR object_kind NOT IN ('source','evidence','assertion') OR length(CAST(object_id AS BLOB)) NOT BETWEEN 1 AND 256 OR typeof(object_revision)!='integer' OR object_revision NOT BETWEEN 1 AND 1024 OR typeof(payload_bytes)!='integer' OR payload_bytes NOT BETWEEN 0 AND 65536 OR typeof(redacted_at)!='integer' OR redacted_at<=0 OR length(CAST(marker AS BLOB))>128 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=m.receipt_id))`,
		// Scalars only; the projection marker is compared natively per receipt.
		`SELECT EXISTS(SELECT 1 FROM erasure_operational_redactions m WHERE length(CAST(receipt_id AS BLOB))!=36 OR object_kind!='state_projection' OR copy_kind!='state_projection' OR length(CAST(object_id AS BLOB))!=64 OR typeof(object_revision)!='integer' OR object_revision<1 OR typeof(payload_bytes)!='integer' OR payload_bytes NOT BETWEEN 0 AND 131072 OR typeof(redacted_at)!='integer' OR redacted_at<=0 OR length(CAST(marker AS BLOB))>128 OR NOT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=m.receipt_id))`,
		// This ledger proof supports atom roots and source roots only. Other
		// retained root families require their own immutable source proof.
		`SELECT EXISTS(SELECT 1 FROM erasure_working_context_roots) OR EXISTS(SELECT 1 FROM erasure_procedure_roots)`,
	}
	for _, q := range queries {
		var bad bool
		if err := c.guard.lease.tx.QueryRowContext(ctx, q).Scan(&bad); err != nil {
			return err
		}
		if bad {
			return erasureNotFound()
		}
	}
	return nil
}

// Each call consumes at most one retained identity; roots are separately capped
// by the immutable receipt format at 32. Closure hashing streams canonical JSON.
func (c *soloIntegrityErasureCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, erasureNotFound()
	}
	work := ctx
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
			done = false
		}
	}()
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.done {
		return true, nil
	}
	switch c.phase {
	case 0:
		err = c.authority(work)
	case 1:
		err = c.next(work)
	case 2:
		err = c.object(work)
	case 3:
		err = c.edgeRow(work)
	case 4:
		err = c.authorityRow(work)
	case 5:
		err = c.finishReceipt(work)
	case 6:
		err = c.sequenceRow(work)
	case 7:
		err = c.redactionRow(work)
	case 8:
		err = c.stateRow(work)
	default:
		err = erasureNotFound()
	}
	if err == nil {
		err = c.fence(work)
	}
	return c.done, err
}

func (c *soloIntegrityErasureCursor) authority(ctx context.Context) error {
	var row, revision int64
	var receipt, kind, id, members, binding string
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT rowid,receipt_id,subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE rowid>? ORDER BY rowid LIMIT 1`, c.last).Scan(&row, &receipt, &kind, &id, &revision, &members, &binding)
	if errors.Is(err, sql.ErrNoRows) {
		c.phase = 1
		c.last = 0
		return nil
	}
	if err != nil {
		return err
	}
	if kind != "atom" {
		if err = c.sourceAuthority(ctx, receipt, kind, id, revision, members, binding); err != nil {
			return err
		}
		c.last = row
		return nil
	}
	object, ok := c.snapshot.Objects[id]
	if !ok || object.Revision < revision || !episodePermitted(c.snapshot, c.get, object) || !episodePermitted(c.snapshot, c.history, object) {
		return erasureNotFound()
	}
	var scopes []string
	if json.Unmarshal([]byte(members), &scopes) != nil || len(scopes) != 0 {
		return erasureNotFound()
	}
	raw, _ := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{erasureObjectKey{"atom", id, revision}, nil})
	if knowledgeHash(raw) != binding {
		return erasureNotFound()
	}
	var found int
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE atom_id=? AND atom_revision=? AND payload_version=1`, id, revision).Scan(&found); err != nil {
		return err
	}
	if found != 1 {
		return erasureNotFound()
	}
	c.last = row
	return nil
}

// sourceAuthority authenticates one evidence or assertion authority subject of
// a source-root receipt from immutable metadata only: its root binding, the
// canonical evidence memberships recorded at erasure, the binding hash that
// addAuthoritySubject sealed, and the owner's current GET and HISTORY on that
// provenance object. No envelope, actor or interpretation is selected.
func (c *soloIntegrityErasureCursor) sourceAuthority(ctx context.Context, receipt, kind, id string, revision int64, members, binding string) error {
	if domain.ValidateID(receipt) != nil || domain.ValidateID(id) != nil {
		return erasureNotFound()
	}
	// Evidence and atoms occupy separate namespaces; a collision never borrows
	// an atom guard.
	if _, ok := c.snapshot.Objects[id]; ok {
		return erasureNotFound()
	}
	var bound bool
	var err error
	switch kind {
	case "evidence":
		err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT ?2=1 AND EXISTS(SELECT 1 FROM erasure_source_roots r JOIN assertion_versions v ON v.assertion_id=r.assertion_id
 WHERE r.receipt_id=?1 AND v.evidence_id=?3 AND v.version BETWEEN 1 AND r.expected_version)
 AND NOT EXISTS(SELECT 1 FROM erasure_atom_roots WHERE receipt_id=?1)`, receipt, revision, id).Scan(&bound)
	case "assertion":
		err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_source_roots r JOIN assertions a ON a.assertion_id=r.assertion_id
 JOIN assertion_versions f ON f.assertion_id=r.assertion_id AND f.version=1
 WHERE r.receipt_id=?1 AND r.assertion_id=?3 AND r.expected_version=?2 AND a.current_version=?2 AND f.evidence_id=?3)
 AND NOT EXISTS(SELECT 1 FROM erasure_atom_roots WHERE receipt_id=?1)`, receipt, revision, id).Scan(&bound)
	default:
		return erasureNotFound()
	}
	if err != nil {
		return err
	}
	if !bound {
		return erasureNotFound()
	}
	// An assertion's authority is its founding evidence's provenance object.
	var bounded bool
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(i.scopes AS BLOB)) BETWEEN 2 AND 16384 AND length(CAST(e.memberships AS BLOB)) BETWEEN 2 AND 16384 AND e.evidence_version=1
 FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE i.receipt_id=?`, id).Scan(&bounded); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return erasureNotFound()
		}
		return err
	}
	if !bounded {
		return erasureNotFound()
	}
	var rawScopes, recorded string
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT i.scopes,e.memberships FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE i.receipt_id=?`, id).Scan(&rawScopes, &recorded); err != nil {
		return err
	}
	scopes, err := knowledgeScopes(rawScopes)
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	memberships, err := knowledgeScopes(recorded)
	if err != nil || !slices.Equal(scopes, memberships) {
		return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	canonical, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	if members != string(canonical) {
		return erasureNotFound()
	}
	raw, err := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{erasureObjectKey{kind, id, revision}, scopes})
	if err != nil {
		return err
	}
	if knowledgeHash(raw) != binding {
		return erasureNotFound()
	}
	owner := c.guard.owner
	for _, operation := range []string{"get", "history"} {
		snapshot, err := c.guard.store.provenanceSnapshot(ctx, c.guard.lease.tx, id, rawScopes)
		if err != nil {
			return err
		}
		now := soloAuthorityNow(ctx)
		decision, err := soloResolve(ctx, snapshot, soloVariantProvenance(c.guard.store, id, rawScopes), owner.principal, &owner.selector, operation, now, false)
		if err != nil {
			return err
		}
		permission, allowed := decision.Permissions[id]
		if !allowed || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 || decision.Epoch != owner.epoch || !decision.ExpiresAt.After(now) {
			return erasureNotFound()
		}
		if err = c.guard.lease.narrowExpiry(decision.ExpiresAt); err != nil {
			return err
		}
	}
	return c.guard.encode([]any{"source-authority", receipt, kind, id, revision, scopes, binding})
}

// sourceRoot binds one source_root target to its exact native root row: the
// assertion founded by the target evidence at its expected current version.
func (c *soloIntegrityErasureCursor) sourceRoot(ctx context.Context, receipt string, target domain.ErasureTarget) error {
	if domain.ValidateID(target.ID) != nil || target.ExpectedRevision < 1 || target.ExpectedRevision > 1024 {
		return erasureNotFound()
	}
	var count int
	if err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_source_roots s JOIN assertions a ON a.assertion_id=s.assertion_id
 JOIN assertion_versions f ON f.assertion_id=s.assertion_id AND f.version=1
 WHERE s.receipt_id=? AND s.source_receipt_id=? AND s.assertion_id=? AND s.expected_version=? AND a.current_version=s.expected_version AND f.evidence_id=s.source_receipt_id`,
		receipt, target.ID, target.ID, target.ExpectedRevision).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return erasureNotFound()
	}
	return nil
}

// redactionRow consumes one sealed source, evidence or assertion object of a
// source-root receipt. Its single payload redaction must belong to this
// receipt, and the stored copy must equal the sealed marker natively. The
// global count in sequenceRow then rejects any orphan or foreign marker.
func (c *soloIntegrityErasureCursor) redactionRow(ctx context.Context) error {
	var o erasureObjectKey
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT object_kind,object_id,object_revision FROM erasure_objects WHERE receipt_id=? AND object_kind IN ('assertion','evidence','source') AND (object_kind,object_id,object_revision)>(?,?,?) ORDER BY object_kind,object_id,object_revision LIMIT 1`, c.receipt.ReceiptID, c.key.Kind, c.key.ID, c.key.Revision).Scan(&o.Kind, &o.ID, &o.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		c.payloadRedactions += c.count
		c.phase = 1
		if c.state {
			c.phase = 8
		}
		c.count = 0
		c.key = erasureObjectKey{}
		return nil
	}
	if err != nil {
		return err
	}
	if c.count >= domain.ErasureMaxObjects || domain.ValidateID(o.ID) != nil || o.Revision < 1 || o.Revision > 1024 || (o.Kind != "assertion" && o.Revision != 1) {
		return erasureNotFound()
	}
	var bytes, redacted int64
	err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT payload_bytes,redacted_at FROM erasure_payload_redactions WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=?`, c.receipt.ReceiptID, o.Kind, o.ID, o.Revision).Scan(&bytes, &redacted)
	if errors.Is(err, sql.ErrNoRows) {
		return erasureNotFound()
	}
	if err != nil {
		return err
	}
	if bytes < 0 || bytes > 65536 || redacted < c.receipt.RecordedAt.UnixMicro() {
		return erasureNotFound()
	}
	sealed, _, err := erasureBasisPayloadRedaction(ctx, erasureBasisSQLTx{tx: c.guard.lease.tx}, o.Kind, o.ID, o.Revision)
	if errors.Is(err, errErasureBasisSource) {
		return erasureNotFound()
	}
	if err != nil {
		return err
	}
	if !sealed {
		return erasureNotFound()
	}
	switch o.Kind {
	case "source":
		c.sourceRedactions++
	case "evidence":
		c.evidenceRedactions++
	default:
		c.assertionRedactions++
	}
	c.count++
	c.key = o
	return c.guard.encode([]any{"payload-redaction", o, bytes, redacted})
}

// stateRow authenticates the sealed effect, projection image and single
// operational projection redaction of a supported erased State receipt.
func (c *soloIntegrityErasureCursor) stateRow(ctx context.Context) error {
	if !c.state || c.receipt == nil || len(c.receipt.Targets) != 1 {
		return erasureNotFound()
	}
	v, erased, err := soloIntegrityErasedStateFor(ctx, c.guard.lease.tx, c.receipt.Targets[0].ID)
	if err != nil {
		return err
	}
	if !erased || v.Erasure != c.receipt.ReceiptID || v.Redacted < c.receipt.RecordedAt.UnixMicro() {
		return erasureNotFound()
	}
	c.stateEffects++
	c.stateProjections++
	c.operationalRedactions++
	c.phase = 1
	return c.guard.encode([]any{"state-erasure/v1", v})
}

func (c *soloIntegrityErasureCursor) next(ctx context.Context) error {
	var seq int64
	var principal, command string
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT sequence,principal,command_id FROM erasure_receipts WHERE sequence>? ORDER BY sequence LIMIT 1`, c.sequence).Scan(&seq, &principal, &command)
	if errors.Is(err, sql.ErrNoRows) {
		c.phase = 6
		return nil
	}
	if err != nil {
		return err
	}
	receipt, fingerprint, err := erasureReceiptRead(ctx, c.guard.lease.tx, principal, command)
	if err != nil {
		return err
	}
	if receipt == nil || receipt.CoreID != c.guard.core || receipt.Sequence != seq || receipt.PolicyEpoch > c.guard.owner.epoch || !validSHA256(fingerprint) {
		return erasureNotFound()
	}
	// One receipt has one supported root kind; mixed or other roots refuse.
	kind := ""
	for _, target := range receipt.Targets {
		if (target.Kind != "atom" && target.Kind != "source_root") || (kind != "" && kind != target.Kind) {
			return erasureNotFound()
		}
		kind = target.Kind
	}
	if kind == "source_root" {
		// Receipt targets are capped at 32, so this Step stays bounded.
		for _, target := range receipt.Targets {
			if err = c.sourceRoot(ctx, receipt.ReceiptID, target); err != nil {
				return err
			}
		}
		var roots int
		if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_source_roots WHERE receipt_id=?`, receipt.ReceiptID).Scan(&roots); err != nil {
			return err
		}
		if roots != len(receipt.Targets) {
			return erasureNotFound()
		}
		c.sourceRoots += int64(roots)
		// A State root is decided from retained identities before any object.
		if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts r WHERE r.receipt_id=? AND `+soloIntegrityErasedStateRootSQL+`)`, receipt.ReceiptID).Scan(&c.state); err != nil {
			return err
		}
	} else {
		c.atomRoots += int64(len(receipt.Targets))
	}
	if kind != "source_root" {
		c.state = false
	}
	c.receiptEffects, c.receiptProjections, c.receiptEvidence, c.receiptAssertions = 0, 0, 0, 0
	c.kind = kind
	c.receipt = receipt
	c.sequence = seq
	c.phase = 2
	c.count = 0
	c.key = erasureObjectKey{}
	c.closure = sha256.New()
	_, _ = c.closure.Write([]byte(`{"objects":[`))
	return c.guard.encode([]any{"receipt", receipt, fingerprint})
}

func (c *soloIntegrityErasureCursor) stream(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if c.count > 0 {
		_, _ = c.closure.Write([]byte(","))
	}
	_, err = c.closure.Write(raw)
	c.count++
	return err
}

func (c *soloIntegrityErasureCursor) object(ctx context.Context) error {
	var o erasureObject
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT object_kind,object_id,object_revision,binding_hash FROM erasure_objects WHERE receipt_id=? AND (object_kind,object_id,object_revision)>(?,?,?) ORDER BY object_kind,object_id,object_revision LIMIT 1`, c.receipt.ReceiptID, c.key.Kind, c.key.ID, c.key.Revision).Scan(&o.Kind, &o.ID, &o.Revision, &o.BindingHash)
	if errors.Is(err, sql.ErrNoRows) {
		if c.count != int64(c.receipt.ObjectCount) {
			return erasureNotFound()
		}
		if c.state != (c.receiptEffects == 1) || c.receiptEffects > 1 || c.receiptProjections != c.receiptEffects {
			return erasureNotFound()
		}
		c.objects += c.count
		c.phase = 3
		c.count = 0
		_, _ = c.closure.Write([]byte(`],"edges":[`))
		return nil
	}
	if err != nil {
		return err
	}
	if !validSHA256(o.BindingHash) || c.count >= domain.ErasureMaxObjects {
		return erasureNotFound()
	}
	// A source-root closure has only native note copies in this version, plus
	// the sealed effect/projection of a supported erased State root.
	switch {
	case c.kind != "source_root" || o.Kind == "source" || o.Kind == "evidence" || o.Kind == "assertion":
	case c.state && o.Kind == "state_effect" && o.ID == c.receipt.Targets[0].ID:
		c.receiptEffects++
	case c.state && o.Kind == "state_projection":
		c.receiptProjections++
	default:
		return erasureNotFound()
	}
	c.key = o.erasureObjectKey
	return c.stream(o)
}

func (c *soloIntegrityErasureCursor) edgeRow(ctx context.Context) error {
	var e erasureEdge
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision FROM erasure_edges WHERE receipt_id=? AND (parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision)>(?,?,?,?,?,?) ORDER BY parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision LIMIT 1`, c.receipt.ReceiptID, c.edge.From.Kind, c.edge.From.ID, c.edge.From.Revision, c.edge.To.Kind, c.edge.To.ID, c.edge.To.Revision).Scan(&e.From.Kind, &e.From.ID, &e.From.Revision, &e.To.Kind, &e.To.ID, &e.To.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		if c.count != int64(c.receipt.EdgeCount) {
			return erasureNotFound()
		}
		c.edges += c.count
		c.phase = 4
		c.count = 0
		c.key = erasureObjectKey{}
		_, _ = c.closure.Write([]byte(`],"authorities":[`))
		return nil
	}
	if err != nil {
		return err
	}
	if c.count >= domain.ErasureMaxEdges {
		return erasureNotFound()
	}
	c.edge = e
	return c.stream(e)
}

func (c *soloIntegrityErasureCursor) authorityRow(ctx context.Context) error {
	var a erasureAuthority
	var members string
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE receipt_id=? AND (subject_kind,subject_id,subject_revision)>(?,?,?) ORDER BY subject_kind,subject_id,subject_revision LIMIT 1`, c.receipt.ReceiptID, c.key.Kind, c.key.ID, c.key.Revision).Scan(&a.Kind, &a.ID, &a.Revision, &members, &a.BindingHash)
	if errors.Is(err, sql.ErrNoRows) {
		if c.count < 1 {
			return erasureNotFound()
		}
		// A State root's evidence authority is one row although two planner
		// paths add it; its assertion authority is likewise exactly one.
		if c.state && (c.receiptEvidence != 1 || c.receiptAssertions != 1 || c.count != 2) {
			return erasureNotFound()
		}
		c.authorities += c.count
		c.phase = 5
		_, _ = c.closure.Write([]byte(`]}`))
		return nil
	}
	if err != nil {
		return err
	}
	if c.count >= domain.ErasureMaxObjects || json.Unmarshal([]byte(members), &a.Scopes) != nil {
		return erasureNotFound()
	}
	// Each subject was authorized in phase 0; here it must match its receipt.
	if (c.kind == "atom") != (a.Kind == "atom") || (c.kind == "source_root" && a.Kind != "evidence" && a.Kind != "assertion") {
		return erasureNotFound()
	}
	if c.state && a.Kind == "evidence" {
		c.receiptEvidence++
	} else if c.state {
		c.receiptAssertions++
	}
	c.key = a.erasureObjectKey
	return c.stream(a)
}

func (c *soloIntegrityErasureCursor) finishReceipt(ctx context.Context) error {
	if hex.EncodeToString(c.closure.Sum(nil)) != c.receipt.ClosureFingerprint {
		return erasureNotFound()
	}
	var revision, rows, bytes, updated int64
	var phase, kind, key, reason string
	var free, wal, expiry sql.NullInt64
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT revision,phase,cursor_kind,cursor_key,payload_rows_done,payload_bytes_removed,free_pages,wal_bytes,backup_expiry_at,pending_reason,updated_at FROM erasure_gc WHERE receipt_id=?`, c.receipt.ReceiptID).Scan(&revision, &phase, &kind, &key, &rows, &bytes, &free, &wal, &expiry, &reason, &updated)
	if err != nil {
		return err
	}
	if revision < 1 || rows < 0 || bytes < 0 || updated < 1 || len(phase) > 16 || len(kind) > 48 || len(key) > 256 || len(reason) > 64 {
		return erasureNotFound()
	}
	switch phase {
	case "payloads", "compact", "backups", "complete":
	default:
		return erasureNotFound()
	}
	switch reason {
	case "none", "busy", "budget", "disk_full", "io", "backup_horizon_unknown":
	default:
		return erasureNotFound()
	}
	if (free.Valid && free.Int64 < 0) || (wal.Valid && wal.Int64 < 0) || (expiry.Valid && expiry.Int64 <= 0) {
		return erasureNotFound()
	}
	if phase == "complete" && (reason != "none" || !free.Valid || free.Int64 != 0 || !wal.Valid || wal.Int64 != 0 || !expiry.Valid || expiry.Int64 > updated) {
		return erasureNotFound()
	}
	if c.kind == "source_root" {
		// Only a finished local cleanup is supported. backups->complete has no
		// producer yet; the readiness predicate also requires no pending GC work.
		if phase != "backups" || reason != "backup_horizon_unknown" || !free.Valid || !wal.Valid {
			return erasureNotFound()
		}
		if err = soloIntegrityErasedReceiptReady(ctx, c.guard.lease.tx, c.receipt.ReceiptID); err != nil {
			return err
		}
	}
	if err = c.guard.encode([]any{"gc", revision, phase, kind, key, rows, bytes, free, wal, expiry, reason, updated}); err != nil {
		return err
	}
	c.receipts++
	c.gc++
	c.phase = 1
	c.edge = erasureEdge{}
	if c.kind == "source_root" {
		c.phase = 7
		c.count = 0
		c.key = erasureObjectKey{}
	}
	return nil
}

func (c *soloIntegrityErasureCursor) sequenceRow(ctx context.Context) error {
	var count, bad int64
	err := c.guard.lease.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(CASE WHEN name='erasure_receipts' AND typeof(seq)='integer' AND seq=? THEN 0 ELSE 1 END),0) FROM sqlite_sequence`, c.sequence).Scan(&count, &bad)
	if err != nil {
		return err
	}
	if bad != 0 || (c.receipts == 0 && count != 0) || (c.receipts > 0 && count != 1) {
		return erasureNotFound()
	}
	// Every physical root and marker row must have been reached from a
	// supported receipt; an orphan, foreign or atom-receipt marker refuses.
	var roots, redactions, operational, projections int64
	if err = c.guard.lease.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM erasure_source_roots),(SELECT count(*) FROM erasure_payload_redactions),(SELECT count(*) FROM erasure_operational_redactions),(SELECT count(*) FROM erasure_operational_redactions WHERE copy_kind='state_projection' AND object_kind='state_projection')`).Scan(&roots, &redactions, &operational, &projections); err != nil {
		return err
	}
	if roots != c.sourceRoots || redactions != c.payloadRedactions || c.sourceRedactions+c.evidenceRedactions+c.assertionRedactions != c.payloadRedactions {
		return erasureNotFound()
	}
	// Every operational redaction is the one reached projection copy of a
	// supported State receipt; payload redactions stay source/evidence/assertion.
	if operational != c.operationalRedactions || projections != operational || c.stateProjections != operational || c.stateEffects != c.stateProjections {
		return erasureNotFound()
	}
	c.sequenceRows = count
	c.done = true
	return c.guard.encode([]any{"complete", c.receipts, c.objects, c.edges, c.authorities, c.atomRoots, c.gc, c.sequenceRows, c.sequence,
		c.sourceRoots, c.payloadRedactions, c.sourceRedactions, c.evidenceRedactions, c.assertionRedactions,
		c.stateEffects, c.stateProjections, c.operationalRedactions})
}

func (c *soloIntegrityErasureCursor) Finalize(ctx context.Context) (soloIntegrityContentErasure, error) {
	var d soloIntegrityContentErasure
	if c == nil || !c.done {
		return d, erasureNotFound()
	}
	if err := c.fence(ctx); err != nil {
		return d, c.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return soloIntegrityContentErasure{Core: c.guard.core, Schema: c.guard.schema.Digest, Digest: hex.EncodeToString(c.guard.digest.Sum(nil)), Epoch: c.guard.owner.epoch, Receipts: c.receipts, Objects: c.objects, Edges: c.edges, Authorities: c.authorities, AtomRoots: c.atomRoots, GC: c.gc, SequenceRows: c.sequenceRows,
		SourceRoots: c.sourceRoots, PayloadRedactions: c.payloadRedactions, SourceRedactions: c.sourceRedactions, EvidenceRedactions: c.evidenceRedactions, AssertionRedactions: c.assertionRedactions,
		StateEffects: c.stateEffects, StateProjections: c.stateProjections, OperationalRedactions: c.operationalRedactions}, nil
}
