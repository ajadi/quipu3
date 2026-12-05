package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

// These are bounded retained identities, not a source-read or copy capability.
// The completed ledger/catalog must independently prove exhaustive receipt,
// root, authority and redaction coverage before any physical copy is admitted.
type soloIntegrityErasedNote struct {
	ID, Receipt, Assertion, Source, Scopes string
	Event, Fingerprint                     string
	Occurred, Observed                     int64
	Correlation, Causation                 sql.NullString
	Version, Head                          int
	kind                                   string // bound native metadata; old JSON proof encoding is unchanged
}

func soloIntegrityErasedUnavailable() error {
	return domain.Fail("not_available", "erased note metadata or local cleanup is unproved")
}

// A backups marker is not proof by itself: every public local-GC family must
// also be exhausted. External backup expiry remains explicitly unknown.
func soloIntegrityErasedReceiptReady(ctx context.Context, tx *sql.Tx, receipt string) error {
	if tx == nil || domain.ValidateSoloID(receipt) != nil {
		return soloIntegrityErasedUnavailable()
	}
	var ready bool
	err := tx.QueryRowContext(ctx, `SELECT phase='backups' AND pending_reason='backup_horizon_unknown'
 AND revision>0 AND payload_rows_done>0 AND payload_bytes_removed>0
 AND free_pages IS NOT NULL AND free_pages>=0 AND wal_bytes IS NOT NULL AND wal_bytes>=0
 AND backup_expiry_at IS NULL AND updated_at>0 FROM erasure_gc WHERE receipt_id=?`, receipt).Scan(&ready)
	if err != nil || !ready {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	for _, query := range erasurePublicPending() {
		var pending int64
		if err = tx.QueryRowContext(ctx, `SELECT count(*) `+query, receipt).Scan(&pending); err != nil {
			return err
		}
		if pending != 0 {
			return soloIntegrityErasedUnavailable()
		}
	}
	return soloIntegrityContextError(ctx)
}

// erasedNote never selects an envelope, claimed actor or interpretation. Native
// equality checks prove their exact redaction markers instead. A live source
// falls through to the original proof; forged/partial markers never do.
// The state consumer must have drained the note. No memory_policy consumer
// ships, so its bounded outbox may stay pending; the erasure barrier already
// withholds the body from ClaimIntake, and the outbox is encoded as pending work.
func (g *soloIntegrityAtomSourceCursor) erasedNote(ctx context.Context, id string) (proof soloIntegrityErasedNote, erased bool, err error) {
	if g == nil || domain.ValidateSoloID(id) != nil {
		return proof, false, soloIntegrityErasedUnavailable()
	}
	if err = g.fence(ctx); err != nil {
		return proof, false, err
	}
	// Classify using retained identities only. Even native body comparisons
	// wait until the caller's GET/HISTORY permissions have been checked.
	var candidate, held bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(min(typeof(receipt_id)='text' AND length(CAST(receipt_id AS BLOB))=36),0)
 ,EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind IN ('source','evidence') AND object_id=?1)
 OR EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=?1)
 FROM erasure_payload_redactions WHERE object_kind='source' AND object_id=?1 AND object_revision=1`, id).Scan(&candidate, &held); err != nil {
		return proof, false, err
	}
	if !candidate {
		if held {
			return proof, false, soloIntegrityErasedUnavailable()
		}
		return proof, false, soloIntegrityContextError(ctx)
	}
	var valid bool
	err = g.lease.tx.QueryRowContext(ctx, `SELECT e.event_type IN ('client.note/1','client.note/2','conversation.turn/1','git.commit/1','worker.result/1','filesystem.change/1','scheduler.tick/1','state.change/1') AND e.payload_state='receipt'
 AND typeof(e.receipt_id)='text' AND length(CAST(e.receipt_id AS BLOB))=36
 AND typeof(e.source_namespace)='text' AND length(CAST(e.source_namespace AS BLOB)) BETWEEN 3 AND 128
 AND typeof(e.event_id)='text' AND length(CAST(e.event_id AS BLOB)) BETWEEN 1 AND 128
 AND typeof(e.scopes)='text' AND length(CAST(e.scopes AS BLOB)) BETWEEN 2 AND 16384
 AND length(e.fingerprint)=64 AND e.fingerprint NOT GLOB '*[^0-9a-f]*' AND e.occurred_at>0 AND e.observed_at>0
 AND (e.correlation_id IS NULL OR length(CAST(e.correlation_id AS BLOB))<=128)
 AND (e.causation_id IS NULL OR length(CAST(e.causation_id AS BLOB))<=128)
 AND NOT EXISTS(SELECT 1 FROM memory_ingest_bindings m WHERE m.receipt_id=e.receipt_id AND
   (m.fingerprint!=e.fingerprint OR m.source_namespace!=e.source_namespace OR m.memberships!=e.scopes OR m.admitted_at!=e.observed_at))
 AND EXISTS(SELECT 1 FROM evidence_records d WHERE d.evidence_id=e.receipt_id AND d.evidence_version=1
   AND d.trusted_source=e.source_namespace AND d.memberships=e.scopes AND d.occurred_at=e.occurred_at AND d.observed_at=e.observed_at)
 AND (SELECT count(*) FROM intake_outbox o WHERE o.receipt_id=e.receipt_id)=2
 AND NOT EXISTS(SELECT 1 FROM intake_outbox o WHERE o.receipt_id=e.receipt_id AND
   (o.sequence!=e.rowid OR o.consumer NOT IN ('memory_policy','state') OR typeof(o.attempts)!='integer' OR o.attempts<0
    OR (o.leased_until IS NOT NULL AND (typeof(o.leased_until)!='integer' OR o.leased_until<=0))
    OR (o.delivered_at IS NOT NULL AND (typeof(o.delivered_at)!='integer' OR o.delivered_at<=0 OR o.leased_until IS NOT NULL))
    OR (o.consumer='state' AND o.delivered_at IS NULL)))
 AND (e.event_type='state.change/1' OR (NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=e.receipt_id)
 AND NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=e.receipt_id)
 AND NOT EXISTS(SELECT 1 FROM state_intake_identities WHERE receipt_id=e.receipt_id)))
 AND NOT EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=e.receipt_id)
 FROM intake_events e WHERE e.receipt_id=?`, id).Scan(&valid)
	if err != nil || !valid {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	proof.ID = id
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT e.event_type,e.source_namespace,e.scopes,m.receipt_id,e.event_id,e.fingerprint,
 e.occurred_at,e.observed_at,e.correlation_id,e.causation_id FROM intake_events e
 JOIN erasure_payload_redactions m ON m.object_kind='source' AND m.object_id=e.receipt_id AND m.object_revision=1
 WHERE e.receipt_id=?`, id).Scan(&proof.kind, &proof.Source, &proof.Scopes, &proof.Receipt, &proof.Event, &proof.Fingerprint, &proof.Occurred, &proof.Observed, &proof.Correlation, &proof.Causation); err != nil {
		return proof, false, err
	}
	if !ValidIntakeNamespace(proof.Source) || domain.ValidateSoloID(proof.Receipt) != nil {
		return proof, false, soloIntegrityErasedUnavailable()
	}
	if _, err = knowledgeScopes(proof.Scopes); err != nil {
		return proof, false, err
	}
	if err = g.erasedMetadataAuthority(ctx, id, proof.Scopes); err != nil {
		return proof, false, err
	}
	work := ctx
	ctx = work
	if err = g.erasedSourceBinding(ctx, proof); err != nil {
		return proof, false, err
	}
	redacted, _, err := erasureBasisPayloadRedaction(ctx, erasureBasisSQLTx{tx: g.lease.tx}, "source", id, 1)
	if err != nil || !redacted {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	if err = soloIntegrityErasedReceiptReady(ctx, g.lease.tx, proof.Receipt); err != nil {
		return proof, false, err
	}
	redacted, _, err = erasureBasisPayloadRedaction(ctx, erasureBasisSQLTx{tx: g.lease.tx}, "evidence", id, 1)
	if err != nil || !redacted {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(min(length(CAST(assertion_id AS BLOB))=36 AND version BETWEEN 1 AND 1024),0)
 FROM assertion_versions WHERE evidence_id=?`, id).Scan(&valid); err != nil || !valid {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT v.assertion_id,v.version,a.current_version FROM assertion_versions v
 JOIN assertions a ON a.assertion_id=v.assertion_id WHERE v.evidence_id=? AND a.current_version BETWEEN v.version AND 1024`, id).Scan(&proof.Assertion, &proof.Version, &proof.Head); err != nil {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	if domain.ValidateSoloID(proof.Assertion) != nil {
		return proof, false, soloIntegrityErasedUnavailable()
	}
	// Bind the complete native parent chain and each retained redaction identity.
	// The assertion cursor separately proves interpretation equality, after its
	// contributor permissions, while exhaustively visiting every version.
	err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM assertions a WHERE a.assertion_id=? AND a.source_namespace=?
 AND a.current_version=? AND (SELECT count(*) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=a.current_version
 AND NOT EXISTS(SELECT 1 FROM assertion_versions v LEFT JOIN evidence_records d ON d.evidence_id=v.evidence_id
   LEFT JOIN erasure_payload_redactions m ON m.object_kind='assertion' AND m.object_id=v.assertion_id AND m.object_revision=v.version
   WHERE v.assertion_id=a.assertion_id AND (v.version NOT BETWEEN 1 AND a.current_version OR length(CAST(v.evidence_id AS BLOB))!=36
    OR d.evidence_id IS NULL OR d.evidence_version!=1 OR d.trusted_source!=a.source_namespace OR d.memberships!=?
    OR v.supporting_roots!=json_array(json_object('evidence_id',v.evidence_id,'version',1)) OR v.opposing_roots!='[]'
    OR (v.version=1 AND (v.parent_version IS NOT NULL OR v.evidence_id!=a.assertion_id))
    OR (v.version>1 AND v.parent_version IS NOT v.version-1)
    OR m.receipt_id IS NULL OR m.receipt_id!=?
    OR m.marker IS NOT json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id)
    OR NOT EXISTS(SELECT 1 FROM erasure_receipts r JOIN erasure_objects o ON o.receipt_id=r.receipt_id
      WHERE r.receipt_id=m.receipt_id AND r.recorded_at<=m.redacted_at AND o.object_kind='assertion'
      AND o.object_id=v.assertion_id AND o.object_revision=v.version)))
 AND EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.receipt_id=? AND r.assertion_id=a.assertion_id
   AND r.expected_version=a.current_version))`, proof.Assertion, proof.Source, proof.Head, proof.Scopes, proof.Receipt, proof.Receipt).Scan(&valid)
	if err != nil || !valid {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	var same bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_payload_redactions WHERE object_kind='evidence'
 AND object_id=? AND object_revision=1 AND receipt_id=?)`, id, proof.Receipt).Scan(&same); err != nil || !same {
		return proof, false, soloIntegritySafeWorkError(ctx, err, soloIntegrityErasedUnavailable())
	}
	if err = (&soloIntegrityIntakeCursor{guard: g}).attribution(ctx, id, proof.Source, proof.Scopes, proof.kind); err != nil {
		return proof, false, err
	}
	// An erased State root is supported only in its exact sealed shape, under
	// the caller's current per-project State GET/HISTORY as well.
	if proof.kind == "state.change/1" {
		state, erased, e := soloIntegrityErasedStateFor(ctx, g.lease.tx, id)
		if e != nil {
			return proof, false, e
		}
		if !erased || state.Erasure != proof.Receipt {
			return proof, false, soloIntegrityErasedStateUnproved()
		}
		if err = g.erasedStateAccess(ctx, state.Image.Project); err != nil {
			return proof, false, err
		}
	}
	if err = g.fence(ctx); err != nil {
		return proof, false, err
	}
	return proof, true, nil
}

// Public Intake does not create a memory-policy admission binding. Instead,
// reconstruct the exact sourceFrom/addObject seal from retained metadata.
// The independent ledger proof binds both object hashes into the receipt's
// closure; no removed envelope is reconstructed or read here.
func (g *soloIntegrityAtomSourceCursor) erasedSourceBinding(ctx context.Context, proof soloIntegrityErasedNote) error {
	scopes, err := knowledgeScopes(proof.Scopes)
	if err != nil {
		return err
	}
	for _, kind := range []string{"source", "evidence"} {
		binding := struct {
			Fingerprint string   `json:"fingerprint"`
			Namespace   string   `json:"namespace"`
			Memberships []string `json:"memberships"`
		}{proof.Fingerprint, proof.Source, scopes}
		raw, err := json.Marshal(struct {
			Object  erasureObjectKey `json:"object"`
			Binding any              `json:"binding"`
		}{erasureObjectKey{kind, proof.ID, 1}, binding})
		if err != nil {
			return err
		}
		var matched bool
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 AND coalesce(min(binding_hash=?),0)
 FROM erasure_objects WHERE receipt_id=? AND object_kind=? AND object_id=? AND object_revision=1`, knowledgeHash(raw), proof.Receipt, kind, proof.ID).Scan(&matched); err != nil {
			return err
		}
		if !matched {
			return soloIntegrityErasedUnavailable()
		}
	}
	return g.fence(ctx)
}

// This checks metadata scope/expiry only; it does not establish source
// availability, validate any redaction, or return a protected read handle.
func (g *soloIntegrityAtomSourceCursor) erasedMetadataAuthority(ctx context.Context, id, scopes string) error {
	if err := soloEvidencePolicyBounds(ctx, g.lease.tx); err != nil {
		return err
	}
	for _, operation := range []string{"get", "history"} {
		snapshot, e := g.store.provenanceSnapshot(ctx, g.lease.tx, id, scopes)
		if e != nil {
			return e
		}
		now := soloAuthorityNow(ctx)
		decision, e := soloResolve(ctx, snapshot, soloVariantProvenance(g.store, id, scopes), g.owner.principal, &g.owner.selector, operation, now, g.owner.kind == "client")
		if e != nil {
			return e
		}
		permission, ok := decision.Permissions[id]
		if !ok || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 || decision.Epoch != g.owner.epoch || !decision.ExpiresAt.After(now) {
			return provenanceNotFound()
		}
		if err := g.lease.narrowExpiry(decision.ExpiresAt); err != nil {
			return err
		}

	}
	return g.fence(ctx)
}
