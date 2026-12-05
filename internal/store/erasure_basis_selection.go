package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisSelection = errors.New("invalid native selection basis")

// This inert capture retains immutable selection equations, not the original
// admission decision. Native rows omit the admitted selector. After native GC,
// claim/event binding preimages require the previously admitted forward fact;
// a surviving binding hash or first seal cannot reconstruct original authority.
// Relation slices have no lifetime quota; a publisher must stream bounded rows.
type erasureBasisSelectionMetadata struct {
	OutputID           string                              `json:"output_id"`
	Actor              string                              `json:"actor"`
	CommandID          string                              `json:"command_id"`
	Fingerprint        string                              `json:"command_fingerprint"`
	KnowledgeID        string                              `json:"knowledge_id"`
	Revision           int                                 `json:"knowledge_revision"`
	Status             string                              `json:"knowledge_status"`
	BodyHash           string                              `json:"body_sha256"`
	SourcesHash        string                              `json:"sources_sha256"`
	Members            string                              `json:"memberships"`
	MembersHash        string                              `json:"memberships_sha256"`
	Refs               []domain.KnowledgeEvidenceReference `json:"source_refs"`
	RefsHash           string                              `json:"refs_sha256"`
	BindingHash        string                              `json:"binding_sha256"`
	Recorded           int64                               `json:"recorded_at"`
	ClaimHash          string                              `json:"original_claim_commitment_sha256,omitempty"`
	OriginalAvailable  bool                                `json:"original_claim_available"`
	BindingAvailable   bool                                `json:"original_binding_preimage_available"`
	AdmissionAvailable bool                                `json:"original_admission_authority_available"`
}
type erasureBasisSelectionEventMetadata struct {
	EvidenceID         string `json:"evidence_id"`
	Actor              string `json:"actor"`
	CommandID          string `json:"command_id"`
	Fingerprint        string `json:"command_fingerprint"`
	OutputID           string `json:"output_id"`
	SelectionBinding   string `json:"selection_binding_sha256"`
	EventHash          string `json:"original_event_sha256"`
	RefsHash           string `json:"refs_sha256"`
	BindingHash        string `json:"binding_sha256"`
	Recorded           int64  `json:"recorded_at"`
	OriginalAvailable  bool   `json:"original_event_available"`
	BindingAvailable   bool   `json:"original_binding_preimage_available"`
	AdmissionAvailable bool   `json:"original_admission_authority_available"`
}

func erasureBasisSelectionAdd(ctx context.Context, f *erasureBasisSourceFact, predicate, family string, revision int64, parts ...any) error {
	r, err := erasureBasisRelation(ctx, predicate, family, revision, parts...)
	if err == nil && !slices.Contains(f.Relations, r) {
		f.Relations = append(f.Relations, r)
	}
	return err
}

// A first seal is global to this native copy, even when another receipt overlaps.
// Compare scrub bytes in SQLite; never interpret the marker as original content.
func erasureBasisSelectionCopyID(kind, id string) string {
	copyID, _ := erasureRetainedCopyID(kind, id, "", "", "")
	return copyID
}

func erasureBasisSelectionSeal(ctx context.Context, tx erasureBasisReader, kind, id string) (bool, error) {
	copyID := erasureBasisSelectionCopyID(kind, id)
	var count, size int64
	err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(marker AS BLOB)),length(CAST(claim_marker AS BLOB)),length(CAST(address_a AS BLOB)),length(CAST(address_b AS BLOB)),length(CAST(address_c AS BLOB)),length(CAST(address_d AS BLOB)))),0) FROM erasure_retained_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, copyID).Scan(&count, &size)
	if err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	if count != 1 || size > 256 {
		return false, errErasureBasisSelection
	}
	equation := `m.payload_bytes<=128 AND EXISTS(SELECT 1 FROM knowledge_selections s WHERE s.output_id=m.address_a AND s.consumer_claim=m.claim_marker)`
	if kind == "selection_event" {
		equation = `m.payload_bytes<=24576 AND EXISTS(SELECT 1 FROM selection_events e WHERE e.evidence_id=m.address_a AND e.event_metadata=m.marker)`
	}
	equation += ` AND EXISTS(SELECT 1 FROM erasure_retained_copies c WHERE c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision AND c.address_a=m.address_a AND c.address_b=m.address_b AND c.address_c=m.address_c AND c.address_d=m.address_d)`
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_retained_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=1 AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=1 AND m.address_a=? AND m.address_b='' AND m.address_c='' AND m.address_d='' AND m.payload_bytes BETWEEN 0 AND 98304 AND m.redacted_at>0 AND r.recorded_at>0 AND r.recorded_at<=m.redacted_at AND (SELECT count(*) FROM erasure_receipts WHERE receipt_id=m.receipt_id)=1 AND (SELECT count(*) FROM erasure_objects WHERE receipt_id=m.receipt_id AND object_kind=m.object_kind AND object_id=m.object_id AND object_revision=1)=1 AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND m.claim_marker='quipu.erasure-redaction:'||m.receipt_id AND `+equation+`)`, kind, copyID, id).Scan(&valid)
	if err != nil {
		return false, err
	}
	if !valid {
		return false, errErasureBasisSelection
	}
	return true, nil
}

func erasureBasisSelectionLoad(ctx context.Context, tx erasureBasisReader, id string) (selectionRow, []domain.KnowledgeEvidenceReference, bool, error) {
	var r selectionRow
	// Each field is bounded before hydration, independently of the combined row.
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(CASE WHEN length(CAST(actor AS BLOB))>256 OR length(output_id)<>36 OR length(command_id)<>36 OR length(knowledge_id)<>36 OR length(knowledge_status)>8 OR length(fingerprint)<>64 OR length(body_hash)<>64 OR length(sources_hash)<>64 OR length(memberships_hash)<>64 OR length(refs_hash)<>64 OR length(binding_hash)<>64 OR length(CAST(memberships AS BLOB))>16384 OR length(CAST(source_refs AS BLOB))>8192 OR length(CAST(consumer_claim AS BLOB))>128 THEN 1 ELSE 0 END),0) FROM knowledge_selections WHERE output_id=?`, 0, id)
	if err != nil {
		return r, nil, false, err
	}
	err = tx.QueryRowContext(ctx, "SELECT "+selectionColumns+" FROM knowledge_selections WHERE output_id=?", id).Scan(&r.OutputID, &r.Actor, &r.CommandID, &r.Fingerprint, &r.KnowledgeID, &r.Revision, &r.KnowledgeStatus, &r.BodyHash, &r.SourcesHash, &r.Members, &r.MembersHash, &r.SourceRefs, &r.RefsHash, &r.BindingHash, &r.ConsumerClaim, &r.Recorded)
	if err != nil {
		return r, nil, false, err
	}
	scrubbed, err := erasureBasisSelectionSeal(ctx, tx, "selection", id)
	if err != nil {
		return r, nil, false, err
	}
	refs, err := selectionReferences(r.SourceRefs)
	_, normErr := domain.NormalizeKnowledgeSelection(domain.KnowledgeSelection{Version: 1, OutputID: r.OutputID, CommandID: r.CommandID, KnowledgeID: r.KnowledgeID, Revision: r.Revision})
	if err != nil || normErr != nil || !scopepolicy.Text(r.Actor) || !selectionEventTime(r.Recorded) || (r.KnowledgeStatus != "proposed" && r.KnowledgeStatus != "accepted") || !selectionHash(r.Fingerprint) || !selectionHash(r.BodyHash) || !selectionHash(r.SourcesHash) || !selectionHash(r.MembersHash) || !selectionHash(r.RefsHash) || !selectionHash(r.BindingHash) || knowledgeHash([]byte(r.Members)) != r.MembersHash || knowledgeHash([]byte(r.SourceRefs)) != r.RefsHash {
		return r, nil, false, errErasureBasisSelection
	}
	if _, err = knowledgeScopes(r.Members); err != nil {
		return r, nil, false, errErasureBasisSelection
	}
	if !scrubbed {
		if _, err = r.validate(); err != nil {
			return r, nil, false, errErasureBasisSelection
		}
	}
	// Historical immutable version and source closure. Later live heads/lifecycle
	// changes are legal and supply no substitute for the selected native revision.
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM knowledge_records WHERE knowledge_id=?)=1 AND (SELECT count(*) FROM knowledge_versions WHERE knowledge_id=? AND revision=?)=1 AND EXISTS(SELECT 1 FROM knowledge_records k JOIN knowledge_versions v ON v.knowledge_id=k.knowledge_id WHERE k.knowledge_id=? AND v.revision=? AND v.status=? AND v.body_hash=? AND v.sources_hash=? AND k.memberships=? AND k.memberships_hash=? AND v.recorded_at<=? AND k.source_count=? AND (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=k.knowledge_id AND revision=v.revision)=k.source_count AND (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=k.knowledge_id)=k.source_count)`, r.KnowledgeID, r.KnowledgeID, r.Revision, r.KnowledgeID, r.Revision, r.KnowledgeStatus, r.BodyHash, r.SourcesHash, r.Members, r.MembersHash, r.Recorded, len(refs)).Scan(&valid)
	if err != nil {
		return r, nil, false, err
	}
	if !valid {
		return r, nil, false, errErasureBasisSelection
	}
	for _, ref := range refs {
		err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=? AND revision=? AND assertion_id=? AND assertion_version=? AND role=? AND evidence_id=?)=1 AND (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=? AND assertion_id=? AND founding_evidence_id=assertion_id)=1 AND (SELECT count(*) FROM assertion_versions WHERE assertion_id=? AND version=? AND evidence_id=?)=1 AND (SELECT count(*) FROM evidence_records WHERE evidence_id=? AND evidence_version=1)=1`, r.KnowledgeID, r.Revision, ref.AssertionID, ref.Version, ref.Role, ref.EvidenceID, r.KnowledgeID, ref.AssertionID, ref.AssertionID, ref.Version, ref.EvidenceID, ref.EvidenceID).Scan(&valid)
		if err != nil {
			return r, nil, false, err
		}
		if !valid {
			return r, nil, false, errErasureBasisSelection
		}
	}
	return r, refs, scrubbed, nil
}

func erasureBasisSelectionSources(ctx context.Context, f *erasureBasisSourceFact, r selectionRow, refs []domain.KnowledgeEvidenceReference) error {
	if err := erasureBasisSelectionAdd(ctx, f, "knowledge_version", "knowledge_versions", int64(r.Revision), r.KnowledgeID, int64(r.Revision)); err != nil {
		return err
	}
	for _, ref := range refs {
		for _, e := range []struct {
			predicate, family string
			revision          int64
			parts             []any
		}{
			{"knowledge_source", "knowledge_sources", int64(r.Revision), []any{r.KnowledgeID, int64(r.Revision), ref.AssertionID}},
			{"source_assertion", "assertion_versions", int64(ref.Version), []any{ref.AssertionID, int64(ref.Version)}},
			{"source_evidence", "evidence_records", 1, []any{ref.EvidenceID}},
		} {
			if err := erasureBasisSelectionAdd(ctx, f, e.predicate, e.family, e.revision, e.parts...); err != nil {
				return err
			}
		}
	}
	return nil
}

func captureErasureBasisSelectionUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil {
		return zero, errErasureBasisSelection
	}
	if family != "knowledge_selections" && family != "selection_events" && family != "selection_event_roots" {
		return zero, errErasureBasisSelection
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	id := parts[0].(string)
	if domain.ValidateID(id) != nil {
		return zero, errErasureBasisSelection
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, NativeRevision: 1, Relations: []erasureBasisSourceRelation{}}
	var metadata any
	if family == "knowledge_selections" {
		r, refs, scrubbed, e := erasureBasisSelectionLoad(ctx, tx, id)
		if e != nil {
			return zero, e
		}
		m := erasureBasisSelectionMetadata{OutputID: r.OutputID, Actor: r.Actor, CommandID: r.CommandID, Fingerprint: r.Fingerprint, KnowledgeID: r.KnowledgeID, Revision: r.Revision, Status: r.KnowledgeStatus, BodyHash: r.BodyHash, SourcesHash: r.SourcesHash, Members: r.Members, MembersHash: r.MembersHash, Refs: refs, RefsHash: r.RefsHash, BindingHash: r.BindingHash, Recorded: r.Recorded, OriginalAvailable: !scrubbed, BindingAvailable: !scrubbed}
		if !scrubbed {
			m.ClaimHash = knowledgeHash([]byte(r.ConsumerClaim))
		} else {
			if err = erasureBasisSelectionAdd(ctx, &f, "redaction", "erasure_retained_redactions", 0, "selection", erasureBasisSelectionCopyID("selection", id), int64(1)); err != nil {
				return zero, err
			}
		}
		if err = erasureBasisSelectionSources(ctx, &f, r, refs); err != nil {
			return zero, err
		}
		metadata = m
	} else {
		err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(CASE WHEN length(evidence_id)<>36 OR length(output_id)<>36 OR length(command_id)<>36 OR length(CAST(actor AS BLOB))>256 OR length(fingerprint)<>64 OR length(selection_binding_hash)<>64 OR length(event_metadata_hash)<>64 OR length(refs_hash)<>64 OR length(binding_hash)<>64 OR length(CAST(event_metadata AS BLOB))>24576 OR length(CAST(source_refs AS BLOB))>8192 THEN 1 ELSE 0 END),0) FROM selection_events WHERE evidence_id=?`, 0, id)
		if err != nil {
			return zero, err
		}
		var e selectionEventRow
		err = tx.QueryRowContext(ctx, "SELECT "+selectionEventColumns+" FROM selection_events WHERE evidence_id=?", id).Scan(&e.EvidenceID, &e.EvidenceVersion, &e.Actor, &e.CommandID, &e.Fingerprint, &e.OutputID, &e.SelectionBinding, &e.Event, &e.EventHash, &e.SourceRefs, &e.RefsHash, &e.Recorded, &e.BindingHash)
		if err != nil {
			return zero, err
		}
		scrubbed, eErr := erasureBasisSelectionSeal(ctx, tx, "selection_event", id)
		if eErr != nil {
			return zero, eErr
		}
		refs, eErr := selectionReferences(e.SourceRefs)
		if eErr != nil {
			return zero, errErasureBasisSelection
		}
		_, eErr = domain.NormalizeSelectionEvent(domain.SelectionEvent{Version: 1, EvidenceID: id, EvidenceVersion: e.EvidenceVersion, CommandID: e.CommandID, OutputID: e.OutputID})
		if eErr != nil || !scopepolicy.Text(e.Actor) || !selectionEventTime(e.Recorded) || !selectionHash(e.Fingerprint) || !selectionHash(e.SelectionBinding) || !selectionHash(e.EventHash) || !selectionHash(e.RefsHash) || !selectionHash(e.BindingHash) || knowledgeHash([]byte(e.SourceRefs)) != e.RefsHash {
			return zero, errErasureBasisSelection
		}
		if !scrubbed {
			if _, eErr = e.validate(); eErr != nil {
				return zero, errErasureBasisSelection
			}
			if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(CASE WHEN length(CAST(trusted_source AS BLOB))>256 OR length(CAST(claimed_actor AS BLOB))>2048 OR length(CAST(statement_kind AS BLOB))>32 OR length(CAST(memberships AS BLOB))>16384 OR length(CAST(privacy_class AS BLOB))>32 OR length(CAST(retention_class AS BLOB))>32 THEN 1 ELSE 0 END),0) FROM evidence_records WHERE evidence_id=?`, 0, id); err != nil {
				return zero, err
			}
			original, originalErr := erasureBasisReaderLoadSelectionEventMetadata(ctx, tx, id)
			if originalErr != nil {
				return zero, errErasureBasisSelection
			}
			originalBytes, originalErr := json.Marshal(original)
			if originalErr != nil || string(originalBytes) != e.Event {
				return zero, errErasureBasisSelection
			}
		}
		s, _, _, eErr := erasureBasisSelectionLoad(ctx, tx, e.OutputID)
		if eErr != nil {
			return zero, eErr
		}
		if e.SelectionBinding != s.BindingHash || e.SourceRefs != s.SourceRefs || e.RefsHash != s.RefsHash || e.Recorded < s.Recorded {
			return zero, errErasureBasisSelection
		}
		// Reject oversized/orphan/recursive root inventories before loading roots.
		var n, maxBytes int64
		err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(event_evidence_id),length(root_evidence_id))),0) FROM selection_event_roots WHERE event_evidence_id=?`, id).Scan(&n, &maxBytes)
		if err != nil {
			return zero, err
		}
		if n < 1 || n > 16 || maxBytes != 36 {
			return zero, errErasureBasisSelection
		}
		if err = erasureBasisReaderSelectionEventRoots(ctx, tx, e, refs); err != nil {
			return zero, errErasureBasisSelection
		}
		var evidenceExists bool
		err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM evidence_records WHERE evidence_id=? AND evidence_version=1)=1 AND (SELECT count(*) FROM intake_events WHERE receipt_id=?)=1`, id, id).Scan(&evidenceExists)
		if err != nil {
			return zero, err
		}
		if !evidenceExists {
			return zero, errErasureBasisSelection
		}
		if family == "selection_event_roots" {
			root := parts[1].(string)
			var rev int64
			if domain.ValidateID(root) != nil {
				return zero, errErasureBasisSelection
			}
			if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM selection_event_roots WHERE event_evidence_id=? AND root_evidence_id=?`, 0, id, root); err != nil {
				return zero, err
			}
			if err = tx.QueryRowContext(ctx, `SELECT root_version FROM selection_event_roots WHERE event_evidence_id=? AND root_evidence_id=?`, id, root).Scan(&rev); err != nil {
				return zero, err
			}
			if rev != 1 {
				return zero, errErasureBasisSelection
			}
			metadata = struct {
				Event    string `json:"event_evidence_id"`
				Root     string `json:"root_evidence_id"`
				Revision int64  `json:"root_revision"`
			}{id, root, rev}
			if err = erasureBasisSelectionAdd(ctx, &f, "selection_event", "selection_events", 1, id); err != nil {
				return zero, err
			}
			if err = erasureBasisSelectionAdd(ctx, &f, "root_evidence", "evidence_records", 1, root); err != nil {
				return zero, err
			}
		} else {
			metadata = erasureBasisSelectionEventMetadata{EvidenceID: id, Actor: e.Actor, CommandID: e.CommandID, Fingerprint: e.Fingerprint, OutputID: e.OutputID, SelectionBinding: e.SelectionBinding, EventHash: e.EventHash, RefsHash: e.RefsHash, BindingHash: e.BindingHash, Recorded: e.Recorded, OriginalAvailable: !scrubbed, BindingAvailable: !scrubbed}
			if err = erasureBasisSelectionAdd(ctx, &f, "selection", "knowledge_selections", 1, e.OutputID); err != nil {
				return zero, err
			}
			if err = erasureBasisSelectionAdd(ctx, &f, "event_evidence", "evidence_records", 1, id); err != nil {
				return zero, err
			}
			if err = erasureBasisSelectionAdd(ctx, &f, "event_intake", "intake_events", 1, id); err != nil {
				return zero, err
			}
			for _, ref := range refs {
				if err = erasureBasisSelectionAdd(ctx, &f, "root", "selection_event_roots", 1, id, ref.EvidenceID); err != nil {
					return zero, err
				}
			}
			if scrubbed {
				if err = erasureBasisSelectionAdd(ctx, &f, "redaction", "erasure_retained_redactions", 0, "selection_event", erasureBasisSelectionCopyID("selection_event", id), int64(1)); err != nil {
					return zero, err
				}
			}
		}
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func captureErasureBasisSelection(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisSelectionUsing(ctx, reader, family, nativeKey)
}
