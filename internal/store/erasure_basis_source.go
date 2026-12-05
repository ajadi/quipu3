package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

var errErasureBasisSource = errors.New("invalid native erasure source basis")

// Facts contain discovery metadata only. The publisher supplies commit sequence,
// predecessor, producer identity and seals; this adapter does not write anything.
type erasureBasisSourceFact struct {
	Family         string                       `json:"family"`
	NativeKey      string                       `json:"native_key"`
	NativeRevision int64                        `json:"native_revision"`
	Metadata       []byte                       `json:"metadata"`
	MetadataHash   string                       `json:"metadata_hash"`
	Relations      []erasureBasisSourceRelation `json:"relations"`
}

type erasureBasisSourceRelation struct {
	Predicate       string `json:"predicate"`
	TargetFamily    string `json:"target_family"`
	TargetNativeKey string `json:"target_native_key"`
	TargetRevision  int64  `json:"target_revision"`
}

type erasureBasisIntakeMetadata struct {
	ID            string  `json:"receipt_id"`
	Sequence      int64   `json:"sequence"`
	Namespace     string  `json:"source_namespace"`
	EventID       string  `json:"event_id"`
	EventType     string  `json:"event_type"`
	Fingerprint   string  `json:"fingerprint"`
	Scopes        string  `json:"scopes"`
	Occurred      int64   `json:"occurred_at"`
	Observed      int64   `json:"observed_at"`
	CorrelationID *string `json:"correlation_id"`
	CausationID   *string `json:"causation_id"`
	PayloadState  string  `json:"payload_state"`
}

type erasureBasisEvidenceMetadata struct {
	ID            string `json:"evidence_id"`
	Version       int    `json:"evidence_version"`
	TrustedSource string `json:"trusted_source"`
	StatementKind string `json:"statement_kind"`
	Memberships   string `json:"memberships"`
	Occurred      int64  `json:"occurred_at"`
	Observed      int64  `json:"observed_at"`
	Valid         *int64 `json:"valid_at"`
	Privacy       string `json:"privacy_class"`
	Retention     string `json:"retention_class"`
}

func erasureBasisEvidenceProjection(m selectionEventMetadata) erasureBasisEvidenceMetadata {
	return erasureBasisEvidenceMetadata{m.EvidenceID, m.EvidenceVersion, m.TrustedSource, m.StatementKind, m.Memberships, m.Occurred, m.Observed, m.Valid, m.Privacy, m.Retention}
}

func erasureBasisRelation(ctx context.Context, predicate, family string, revision int64, parts ...any) (erasureBasisSourceRelation, error) {
	key, err := encodeErasureBasisNativeKey(ctx, family, parts)
	return erasureBasisSourceRelation{predicate, family, key, revision}, err
}

// Every call replaces the whole relation set for this exact native key.
func captureErasureBasisSourceUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := soloIntegrityContextError(ctx); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"intake_events", "assertions", "assertion_versions", "evidence_records", "evidence_assessments", "evidence_assessment_basis"}, family) {
		return zero, errErasureBasisSource
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	id := parts[0].(string)
	if domain.ValidateID(id) != nil {
		return zero, errErasureBasisSource
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	var metadata any
	switch family {
	case "intake_events":
		var m erasureBasisIntakeMetadata
		m, f.Relations, err = erasureBasisReadIntake(ctx, tx, id)
		metadata, f.NativeRevision = m, 1
	case "evidence_records":
		var m selectionEventMetadata
		m, f.Relations, err = erasureBasisReadEvidence(ctx, tx, id)
		metadata, f.NativeRevision = erasureBasisEvidenceProjection(m), 1
	case "assertions":
		var ns string
		var head int64
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_namespace AS BLOB))),0) FROM assertions WHERE assertion_id=?`, 128, id)
		if err == nil {
			err = tx.QueryRowContext(ctx, `SELECT source_namespace,current_version FROM assertions WHERE assertion_id=?`, id).Scan(&ns, &head)
		}
		if err == nil && (!ValidIntakeNamespace(ns) || head < 1 || head > 1024) {
			err = errErasureBasisSource
		}
		if err == nil {
			var count int
			err = tx.QueryRowContext(ctx, `SELECT count(*) FROM assertion_versions WHERE assertion_id=?`, id).Scan(&count)
			if err == nil && int64(count) != head {
				err = errErasureBasisSource
			}
		}
		for version := int64(1); err == nil && version <= head; version++ {
			_, _, err = erasureBasisReadAssertionVersion(ctx, tx, id, version)
			if err == nil {
				var relation erasureBasisSourceRelation
				relation, err = erasureBasisRelation(ctx, "version", "assertion_versions", version, id, version)
				f.Relations = append(f.Relations, relation)
			}
		}
		metadata = struct {
			ID        string `json:"assertion_id"`
			Namespace string `json:"source_namespace"`
			Head      int64  `json:"current_version"`
		}{id, ns, head}
		f.NativeRevision = head
	case "assertion_versions":
		f.NativeRevision = parts[1].(int64)
		metadata, f.Relations, err = erasureBasisReadAssertionVersion(ctx, tx, id, f.NativeRevision)
	case "evidence_assessments", "evidence_assessment_basis":
		var m erasureBasisAssessmentMetadata
		m, f.Relations, err = erasureBasisReadAssessment(ctx, tx, id)
		metadata, f.NativeRevision = m, 1
		if family == "evidence_assessment_basis" && err == nil {
			root := parts[1].(string)
			var version int64
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM evidence_assessment_basis WHERE assessed_evidence_id=? AND root_evidence_id=?`, 0, id, root)
			if err == nil {
				err = tx.QueryRowContext(ctx, `SELECT root_version FROM evidence_assessment_basis WHERE assessed_evidence_id=? AND root_evidence_id=?`, id, root).Scan(&version)
			}
			if err == nil && (version != 1 || domain.ValidateID(root) != nil || root == id) {
				err = errErasureBasisSource
			}
			if err != nil {
				return zero, err
			}
			metadata = struct {
				Assessed string `json:"assessed_evidence_id"`
				Root     string `json:"root_evidence_id"`
				Version  int64  `json:"root_version"`
			}{id, root, version}
			f.Relations = nil
			for _, target := range []struct{ predicate, family, id string }{{"assessment", "evidence_assessments", id}, {"root", "evidence_records", root}} {
				var r erasureBasisSourceRelation
				r, err = erasureBasisRelation(ctx, target.predicate, target.family, 1, target.id)
				if err != nil {
					break
				}
				f.Relations = append(f.Relations, r)
			}
		}
	}
	if err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	if f.Relations == nil {
		f.Relations = []erasureBasisSourceRelation{}
	}
	return f, soloIntegrityContextError(ctx)
}

// The query is a closed adapter literal. Scalar byte lengths and cardinality
// are checked before any variable-sized native field is hydrated.
func erasureBasisBoundedRow(ctx context.Context, tx erasureBasisReader, query string, limit int, args ...any) error {
	var count, size int
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&count, &size); err != nil {
		return err
	}
	if count != 1 || size < 0 || size > limit {
		return errErasureBasisSource
	}
	return nil
}

func erasureBasisReadIntake(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisIntakeMetadata, []erasureBasisSourceRelation, error) {
	var m erasureBasisIntakeMetadata
	var relations []erasureBasisSourceRelation
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(source_namespace AS BLOB)),length(CAST(event_id AS BLOB)),length(CAST(event_type AS BLOB)),length(CAST(fingerprint AS BLOB)),length(CAST(scopes AS BLOB)),coalesce(length(CAST(correlation_id AS BLOB)),0),coalesce(length(CAST(causation_id AS BLOB)),0),length(CAST(payload_state AS BLOB)))),0) FROM intake_events WHERE receipt_id=?`, 16384, id)
	if err != nil {
		return m, relations, err
	}
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,rowid,source_namespace,event_id,event_type,fingerprint,scopes,occurred_at,observed_at,correlation_id,causation_id,payload_state FROM intake_events WHERE receipt_id=?`, id).Scan(&m.ID, &m.Sequence, &m.Namespace, &m.EventID, &m.EventType, &m.Fingerprint, &m.Scopes, &m.Occurred, &m.Observed, &m.CorrelationID, &m.CausationID, &m.PayloadState)
	var scopes []string
	if err == nil && (m.CorrelationID != nil && (len(*m.CorrelationID) < 1 || len(*m.CorrelationID) > 128) || m.CausationID != nil && (len(*m.CausationID) < 1 || len(*m.CausationID) > 128)) {
		err = errErasureBasisSource
	}
	if err == nil && (m.Sequence <= 0 || !ValidIntakeNamespace(m.Namespace) || !selectionHash(m.Fingerprint) || len(m.EventID) < 1 || len(m.EventID) > 128 || len(m.EventType) < 3 || len(m.EventType) > 64 || !selectionEventTime(m.Occurred) || !selectionEventTime(m.Observed) || json.Unmarshal([]byte(m.Scopes), &scopes) != nil || scopes == nil || len(scopes) > 16 || m.PayloadState != "original" && m.PayloadState != "receipt") {
		err = errErasureBasisSource
	}
	if err == nil && len(scopes) > 0 {
		_, err = knowledgeScopes(m.Scopes)
	}
	if err != nil {
		return m, relations, err
	}
	redacted, relation, err := erasureBasisPayloadRedaction(ctx, tx, "source", id, 1)
	if err != nil {
		return m, relations, err
	}
	if redacted {
		if m.PayloadState != "receipt" {
			return m, relations, errErasureBasisSource
		}
		relations = append(relations, relation)
	} else if m.PayloadState == "receipt" {
		var family, receipt string
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(family),''),coalesce(min(receipt_id),'') FROM (
		 SELECT 'source_lifecycle_receipts' family,r.receipt_id FROM source_lifecycle_receipts r JOIN intake_events i ON i.receipt_id=r.evidence_id WHERE i.receipt_id=?1 AND r.operation='retain_receipt' AND i.event_type='client.note/2' AND i.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id) AND NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=i.receipt_id) AND NOT EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=i.receipt_id)
		 UNION ALL SELECT 'source_retention_receipts',r.receipt_id FROM source_retention_receipts r JOIN intake_events i ON i.receipt_id=r.evidence_id WHERE i.receipt_id=?1 AND r.operation='delete' AND (i.event_type!='state.change/1' OR r.state_horizon>=i.rowid) AND i.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id)
		) WHERE NOT EXISTS(SELECT 1 FROM intake_outbox WHERE receipt_id=?1 AND delivered_at IS NULL)`, id).Scan(&count, &family, &receipt)
		if err == nil && count != 1 {
			err = errErasureBasisSource
		}
		if err == nil {
			relation, err = erasureBasisRelation(ctx, "retention", family, 0, receipt)
			relations = append(relations, relation)
		}
	}
	return m, relations, err
}

func erasureBasisReadEvidence(ctx context.Context, tx erasureBasisReader, id string) (selectionEventMetadata, []erasureBasisSourceRelation, error) {
	m := selectionEventMetadata{EvidenceID: id}
	var relations []erasureBasisSourceRelation
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(trusted_source AS BLOB)),length(CAST(claimed_actor AS BLOB)),length(CAST(statement_kind AS BLOB)),length(CAST(memberships AS BLOB)),length(CAST(privacy_class AS BLOB)),length(CAST(retention_class AS BLOB)))),0) FROM evidence_records WHERE evidence_id=?`, 16384, id)
	if err != nil {
		return m, relations, err
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(claimed_actor AS BLOB))),0) FROM evidence_records WHERE evidence_id=?`, 2048, id); err != nil {
		return m, relations, err
	}
	err = tx.QueryRowContext(ctx, `SELECT evidence_version,trusted_source,claimed_actor,statement_kind,memberships,occurred_at,observed_at,valid_at,privacy_class,retention_class FROM evidence_records WHERE evidence_id=?`, id).Scan(&m.EvidenceVersion, &m.TrustedSource, &m.ClaimedActor, &m.StatementKind, &m.Memberships, &m.Occurred, &m.Observed, &m.Valid, &m.Privacy, &m.Retention)
	if err != nil {
		return m, relations, err
	}
	i, _, err := erasureBasisReadIntake(ctx, tx, id)
	if err != nil || m.EvidenceVersion != 1 || m.TrustedSource != i.Namespace || m.Memberships != i.Scopes || m.Occurred != i.Occurred || m.Observed != i.Observed || !slices.Contains([]string{"unknown", "observation", "proposal", "decision", "hypothesis", "correction"}, m.StatementKind) || m.Privacy != "private" || m.Retention != "retained" || m.Valid != nil && !selectionEventTime(*m.Valid) {
		return m, relations, errErasureBasisSource
	}
	redacted, redaction, err := erasureBasisPayloadRedaction(ctx, tx, "evidence", id, 1)
	if err == nil && !redacted {
		err = m.validate()
	}
	if err != nil {
		return m, relations, err
	}
	r, err := erasureBasisRelation(ctx, "source", "intake_events", 1, id)
	relations = append(relations, r)
	if redacted {
		relations = append(relations, redaction)
	}
	return m, relations, err
}

func erasureBasisPayloadRedaction(ctx context.Context, tx erasureBasisReader, kind, id string, revision int64) (bool, erasureBasisSourceRelation, error) {
	var zero erasureBasisSourceRelation
	// Body equality is evaluated natively; no original or marker body is hydrated.
	var count, matched int
	var receipt string
	err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(EXISTS(SELECT 1 FROM erasure_receipts r JOIN erasure_objects o ON o.receipt_id=r.receipt_id WHERE r.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision AND r.recorded_at<=m.redacted_at) AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND CASE m.object_kind WHEN 'source' THEN EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=m.object_id AND envelope=m.marker AND payload_state='receipt') WHEN 'evidence' THEN EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=m.object_id AND claimed_actor=m.marker) WHEN 'assertion' THEN EXISTS(SELECT 1 FROM assertion_versions WHERE assertion_id=m.object_id AND version=m.object_revision AND interpretation=m.marker) END),0),CASE WHEN max(length(CAST(receipt_id AS BLOB)))<=36 THEN coalesce(min(receipt_id),'') ELSE '' END FROM erasure_payload_redactions m WHERE object_kind=? AND object_id=? AND object_revision=?`, kind, id, revision).Scan(&count, &matched, &receipt)
	if err != nil {
		return false, zero, err
	}
	if count == 0 {
		if hooks, _ := ctx.Value(soloIntegrityOperationHooksKey{}).(*soloIntegrityOperationHooks); hooks != nil && hooks.reportOriginalProbe != nil {
			hooks.reportOriginalProbe(ctx)
		}
		var forged int
		err = tx.QueryRowContext(ctx, `SELECT CASE ?1 WHEN 'source' THEN EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=?2 AND CASE WHEN json_valid(envelope) THEN json_extract(envelope,'$.type') END='quipu.erasure-redaction/1') WHEN 'evidence' THEN EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=?2 AND CASE WHEN json_valid(claimed_actor) THEN json_extract(claimed_actor,'$.type') END='quipu.erasure-redaction/1') WHEN 'assertion' THEN EXISTS(SELECT 1 FROM assertion_versions WHERE assertion_id=?2 AND version=?3 AND CASE WHEN json_valid(interpretation) THEN json_extract(interpretation,'$.type') END='quipu.erasure-redaction/1') END`, kind, id, revision).Scan(&forged)
		if err != nil {
			return false, zero, err
		}
		if forged != 0 {
			return false, zero, errErasureBasisSource
		}
		return false, zero, nil
	}
	if count != 1 || matched != 1 || domain.ValidateID(receipt) != nil {
		return false, zero, errErasureBasisSource
	}
	r, err := erasureBasisRelation(ctx, "redaction", "erasure_payload_redactions", 0, kind, id, revision)
	return true, r, err
}

type erasureBasisAssertionMetadata struct {
	ID         string         `json:"assertion_id"`
	Version    int64          `json:"version"`
	EvidenceID string         `json:"evidence_id"`
	Supporting string         `json:"supporting_roots"`
	Opposing   string         `json:"opposing_roots"`
	Parent     sql.NullInt64  `json:"parent_version"`
	Status     string         `json:"status"`
	AcceptedBy sql.NullString `json:"accepted_by"`
	AcceptedAt sql.NullInt64  `json:"accepted_at"`
	Created    int64          `json:"created_at"`
}

func erasureBasisReadAssertionVersion(ctx context.Context, tx erasureBasisReader, id string, version int64) (erasureBasisAssertionMetadata, []erasureBasisSourceRelation, error) {
	m := erasureBasisAssertionMetadata{ID: id, Version: version}
	var relations []erasureBasisSourceRelation
	if version < 1 || version > 1024 {
		return m, relations, errErasureBasisSource
	}
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(evidence_id AS BLOB)),length(CAST(supporting_roots AS BLOB)),length(CAST(opposing_roots AS BLOB)),length(CAST(status AS BLOB)),coalesce(length(CAST(accepted_by AS BLOB)),0))),0) FROM assertion_versions WHERE assertion_id=? AND version=?`, 2048, id, version)
	if err != nil {
		return m, relations, err
	}
	err = tx.QueryRowContext(ctx, `SELECT evidence_id,supporting_roots,opposing_roots,parent_version,status,accepted_by,accepted_at,created_at FROM assertion_versions WHERE assertion_id=? AND version=?`, id, version).Scan(&m.EvidenceID, &m.Supporting, &m.Opposing, &m.Parent, &m.Status, &m.AcceptedBy, &m.AcceptedAt, &m.Created)
	if err != nil || domain.ValidateID(m.EvidenceID) != nil || version == 1 && (m.Parent.Valid || m.EvidenceID != id) || version > 1 && (!m.Parent.Valid || m.Parent.Int64 != version-1) || m.Status != "proposed" && m.Status != "accepted" || m.Status == "proposed" && (m.AcceptedBy.Valid || m.AcceptedAt.Valid) || m.Status == "accepted" && (!m.AcceptedBy.Valid || !m.AcceptedAt.Valid || len(m.AcceptedBy.String) < 1 || len(m.AcceptedBy.String) > 256 || !selectionEventTime(m.AcceptedAt.Int64)) || !selectionEventTime(m.Created) {
		return m, relations, errErasureBasisSource
	}
	var namespace string
	var head int64
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_namespace AS BLOB))),0) FROM assertions WHERE assertion_id=?`, 128, id)
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT source_namespace,current_version FROM assertions WHERE assertion_id=?`, id).Scan(&namespace, &head)
	}
	if err != nil || head < version || head > 1024 {
		return m, relations, errErasureBasisSource
	}
	e, _, err := erasureBasisReadEvidence(ctx, tx, m.EvidenceID)
	if err != nil || e.TrustedSource != namespace {
		return m, relations, errErasureBasisSource
	}
	founding, _, err := erasureBasisReadEvidence(ctx, tx, id)
	if err != nil || e.Memberships != founding.Memberships || founding.TrustedSource != namespace {
		return m, relations, errErasureBasisSource
	}
	// Both native writers retain exactly their admitted Evidence root, including
	// interpretation/acceptance revisions that reuse the previous Evidence ID.
	root, _ := json.Marshal([]struct {
		ID      string `json:"evidence_id"`
		Version int    `json:"version"`
	}{{m.EvidenceID, 1}})
	if m.Supporting != string(root) || m.Opposing != "[]" {
		return m, relations, errErasureBasisSource
	}
	if version > 1 {
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM assertion_versions WHERE assertion_id=? AND version=?`, id, version-1).Scan(&count)
		if err != nil || count != 1 {
			return m, relations, errErasureBasisSource
		}
		r, e := erasureBasisRelation(ctx, "parent", "assertion_versions", version-1, id, version-1)
		if e != nil {
			return m, relations, e
		}
		relations = append(relations, r)
	}
	r, err := erasureBasisRelation(ctx, "assertion", "assertions", 0, id)
	if err != nil {
		return m, relations, err
	}
	relations = append(relations, r)
	r, err = erasureBasisRelation(ctx, "supporting_root", "evidence_records", 1, m.EvidenceID)
	if err != nil {
		return m, relations, err
	}
	relations = append(relations, r)
	redacted, r, err := erasureBasisPayloadRedaction(ctx, tx, "assertion", id, version)
	if redacted {
		relations = append(relations, r)
	}
	return m, relations, err
}

type erasureBasisAssessmentMetadata struct {
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
	Actor           string `json:"actor"`
	CommandID       string `json:"command_id"`
	Fingerprint     string `json:"fingerprint"`
	Kind            string `json:"kind"`
	MetadataHash    string `json:"metadata_hash"`
	Basis           string `json:"independent_of"`
	RefsHash        string `json:"refs_hash"`
	Recorded        int64  `json:"recorded_at"`
	BindingHash     string `json:"binding_hash"`
}

func erasureBasisReadAssessment(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisAssessmentMetadata, []erasureBasisSourceRelation, error) {
	var m erasureBasisAssessmentMetadata
	var relations []erasureBasisSourceRelation
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(actor AS BLOB)),length(CAST(command_id AS BLOB)),length(CAST(fingerprint AS BLOB)),length(CAST(kind AS BLOB)),length(CAST(evidence_metadata AS BLOB)),length(CAST(metadata_hash AS BLOB)),length(CAST(independent_of AS BLOB)),length(CAST(refs_hash AS BLOB)),length(CAST(binding_hash AS BLOB)))),0) FROM evidence_assessments WHERE evidence_id=?`, domain.MaxSelectionEventMetadata, id)
	if err != nil {
		return m, relations, err
	}
	r, found, err := erasureBasisReaderEvidenceAssessmentLoad(ctx, tx, "evidence_id=?", id)
	if err != nil || !found {
		return m, relations, errErasureBasisSource
	}
	q, err := r.validate()
	if err != nil {
		return m, relations, err
	}
	if err = erasureBasisReaderEvidenceAssessmentWitnesses(ctx, tx, q); err != nil {
		return m, relations, err
	}
	current, _, err := erasureBasisReadEvidence(ctx, tx, id)
	if err != nil {
		return m, relations, err
	}
	var original selectionEventMetadata
	if err = selectionEventDecode(r.Metadata, &original); err != nil {
		return m, relations, err
	}
	if erasureBasisEvidenceProjection(current) != erasureBasisEvidenceProjection(original) {
		// Valid pointers require value equality rather than pointer identity.
		left, _ := json.Marshal(erasureBasisEvidenceProjection(current))
		right, _ := json.Marshal(erasureBasisEvidenceProjection(original))
		if string(left) != string(right) {
			return m, relations, errErasureBasisSource
		}
	}
	if current.ClaimedActor != original.ClaimedActor {
		redacted, _, e := erasureBasisPayloadRedaction(ctx, tx, "evidence", id, 1)
		if e != nil || !redacted {
			return m, relations, errErasureBasisSource
		}
	}
	m = erasureBasisAssessmentMetadata{r.EvidenceID, r.EvidenceVersion, r.Actor, r.CommandID, r.Fingerprint, r.Kind, r.MetadataHash, r.Basis, r.RefsHash, r.Recorded, r.BindingHash}
	rr, err := erasureBasisRelation(ctx, "assessed", "evidence_records", 1, id)
	if err != nil {
		return m, relations, err
	}
	relations = append(relations, rr)
	for _, root := range q.IndependentOf {
		if _, _, err = erasureBasisReadEvidence(ctx, tx, root.EvidenceID); err != nil {
			return m, relations, err
		}
		rr, err = erasureBasisRelation(ctx, "basis", "evidence_assessment_basis", 1, id, root.EvidenceID)
		if err != nil {
			return m, relations, err
		}
		relations = append(relations, rr)
	}
	return m, relations, nil
}

func captureErasureBasisSource(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisSourceUsing(ctx, reader, family, nativeKey)
}
