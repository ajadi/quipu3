package store

// Reader-specialized copies retain the existing capture-only query semantics.
// They never arm leases or publish writes. Global lifecycle helpers are unchanged.
import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func erasureBasisReaderCompositionReaderFrame(ctx context.Context, tx erasureBasisReader, timeline string, revision int) (compositionNotificationFrame, sql.NullString, error) {
	f := compositionNotificationFrame{TimelineID: timeline, Revision: revision}
	var marker, target sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT command_id,principal,fingerprint,change_kind,arrival,target_segment_id,recorded_at,composition_binding_id FROM temporal_frames WHERE timeline_id=? AND revision=?`, timeline, revision).Scan(&f.CommandID, &f.Principal, &f.Fingerprint, &f.ChangeKind, &f.Arrival, &target, &f.RecordedAt, &marker)
	if err != nil || (f.ChangeKind == "correction" || f.ChangeKind == "world_change") != target.Valid {
		return f, marker, compositionUnavailable()
	}
	f.TargetSegmentID = target.String
	f.Segments, err = erasureBasisReaderTemporalSegments(ctx, tx, timeline, revision)
	if err != nil || validateCompositionFrame(f) != nil {
		return f, marker, compositionUnavailable()
	}
	var count, minimum, maximum int
	if tx.QueryRowContext(ctx, `SELECT count(*),min(ordinal),max(ordinal) FROM temporal_segments WHERE timeline_id=? AND revision=?`, timeline, revision).Scan(&count, &minimum, &maximum) != nil || count != len(f.Segments) || minimum != 0 || maximum != count-1 {
		return f, marker, compositionUnavailable()
	}
	var root string
	if tx.QueryRowContext(ctx, `SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?`, timeline).Scan(&root) != nil || domain.ValidateID(root) != nil {
		return f, marker, compositionUnavailable()
	}
	initial, err := erasureBasisReaderTemporalLoadSource(ctx, tx, domain.TemporalReference{AssertionID: timeline, Version: 1})
	if err != nil || initial.EvidenceID != root {
		return f, marker, compositionUnavailable()
	}
	for _, segment := range f.Segments {
		source, err := erasureBasisReaderTemporalLoadSource(ctx, tx, segment.Source)
		if err != nil || domain.ValidateID(source.EvidenceID) != nil {
			return f, marker, compositionUnavailable()
		}
	}
	return f, marker, nil
}

func erasureBasisReaderConsolidationReferences(ctx context.Context, tx erasureBasisReader, kind, principal, id string) (string, []consolidationReference, error) {
	var manifest string
	if err := tx.QueryRowContext(ctx, `SELECT source_refs FROM consolidation_reference_sets
	 WHERE copy_kind=? AND principal=? AND copy_id=?`, kind, principal, id).Scan(&manifest); err != nil {
		return "", nil, erasureNotFound()
	}
	if len(manifest) > 131072 {
		return "", nil, erasureBound()
	}
	rows, err := tx.QueryContext(ctx, `SELECT group_id,source_kind,source_id,source_version FROM consolidation_references
	 WHERE copy_kind=? AND principal=? AND copy_id=? ORDER BY group_id,source_kind,source_id,source_version LIMIT 513`, kind, principal, id)
	if err != nil {
		return "", nil, err
	}
	var refs []consolidationReference
	for rows.Next() {
		var r consolidationReference
		if err = rows.Scan(&r.GroupID, &r.Kind, &r.ID, &r.Version); err != nil {
			break
		}
		refs = append(refs, r)
		if len(refs) > 512 {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return "", nil, err
	}
	raw, _ := json.Marshal(refs)
	if len(refs) == 0 || string(raw) != manifest {
		return "", nil, erasureNotFound()
	}
	request := consolidation.Request{Operation: consolidation.Operation, ID: id,
		Handler: consolidation.HandlerRef{ID: "reference-validation", Version: 1}, ConfigurationRevision: "reference-validation"}
	for _, r := range refs {
		if len(request.Groups) == 0 || request.Groups[len(request.Groups)-1].ID != r.GroupID {
			request.Groups = append(request.Groups, consolidation.Group{ID: r.GroupID})
		}
		g := &request.Groups[len(request.Groups)-1]
		g.Sources = append(g.Sources, consolidation.Source{Kind: r.Kind, ID: r.ID, Version: r.Version})
	}
	// The request projection can repeat a group identifier per source; the
	// authoritative request-size check already ran at publication/migration.
	if consolidation.ValidateRequest(request, false) != nil {
		return "", nil, erasureNotFound()
	}
	return manifest, refs, nil
}

func erasureBasisReaderErasureCommandMetadata(ctx context.Context, tx erasureBasisReader, kind, relation string) (erasureCommandBinding, error) {
	var b erasureCommandBinding
	var query string
	switch kind {
	case "contradiction_command":
		query = `SELECT principal,command_id,fingerprint,policy_version,relation_id,correlation_id,
		 left_id,right_id,left_event,right_event,relation_event,left_revision,right_revision,recorded_at,0,NULL,NULL
		 FROM contradiction_commands WHERE relation_id=?`
	case "supersession_command":
		query = `SELECT principal,command_id,fingerprint,policy_version,relation_id,correlation_id,
		 old_id,new_id,old_event,new_event,relation_event,old_revision,new_revision,recorded_at,change_sequence,
		 composition_binding_id,history_record_version FROM supersession_commands WHERE relation_id=?`
	default:
		return b, erasureNotFound()
	}
	err := tx.QueryRowContext(ctx, query, relation).Scan(&b.Principal, &b.Command, &b.Fingerprint, &b.Policy,
		&b.Relation, &b.Correlation, &b.Left, &b.Right, &b.LeftEvent, &b.RightEvent, &b.RelationEvent,
		&b.LeftRevision, &b.RightRevision, &b.Recorded, &b.Sequence, &b.Composition, &b.HistoryFormat)
	return b, err
}

func erasureBasisReaderErasureReceiptRead(ctx context.Context, tx erasureBasisReader, principal, command string) (*domain.ErasureReceipt, string, error) {
	var r domain.ErasureReceipt
	var fingerprint string
	var recorded int64
	var targets int
	err := tx.QueryRowContext(ctx, `SELECT version,core_id,sequence,receipt_id,command_id,policy_id,policy_version,policy_epoch,
	 target_count,object_count,edge_count,closure_fingerprint,recorded_at,command_fingerprint FROM erasure_receipts WHERE principal=? AND command_id=?`, principal, command).
		Scan(&r.Version, &r.CoreID, &r.Sequence, &r.ReceiptID, &r.CommandID, &r.PolicyID, &r.PolicyVersion, &r.PolicyEpoch,
			&targets, &r.ObjectCount, &r.EdgeCount, &r.ClosureFingerprint, &recorded, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if r.Version != 1 || domain.ValidateID(r.CoreID) != nil || domain.ValidateID(r.ReceiptID) != nil || r.Sequence < 1 || r.PolicyEpoch < 1 ||
		targets < 1 || targets > domain.ErasureMaxTargets || r.ObjectCount < 1 || r.ObjectCount > domain.ErasureMaxObjects ||
		r.EdgeCount < 0 || r.EdgeCount > domain.ErasureMaxEdges || !validSHA256(r.ClosureFingerprint) || !validSHA256(fingerprint) || recorded < 1 {
		return nil, "", erasureNotFound()
	}
	r.RecordedAt = time.UnixMicro(recorded).UTC()
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT 'source_root',source_receipt_id,expected_version FROM erasure_source_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'atom',atom_id,expected_revision FROM erasure_atom_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'working_context',context_id,expected_revision FROM erasure_working_context_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'procedure',candidate_id,expected_revision FROM erasure_procedure_roots WHERE receipt_id=?1 ORDER BY 1,2`, domain.ErasureMaxTargets,
		func(rows erasureBasisRows) error {
			var target domain.ErasureTarget
			if err := rows.Scan(&target.Kind, &target.ID, &target.ExpectedRevision); err != nil {
				return err
			}
			r.Targets = append(r.Targets, target)
			return nil
		}, r.ReceiptID)
	if err != nil {
		return nil, "", err
	}
	if len(r.Targets) != targets {
		return nil, "", erasureNotFound()
	}
	_, err = domain.NormalizeErasure(domain.ErasureRequest{Version: r.Version, CommandID: r.CommandID, PolicyID: r.PolicyID, PolicyVersion: r.PolicyVersion, Targets: r.Targets})
	return &r, fingerprint, err
}

func erasureBasisReaderErasureRows(ctx context.Context, tx erasureBasisReader, query string, limit int, scan func(erasureBasisRows) error, args ...any) error {
	args = append(args, limit+1)
	rows, err := tx.QueryContext(ctx, query+" LIMIT ?", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		if count > limit {
			return erasureBound()
		}
		if err = scan(rows); err != nil {
			return err
		}
	}
	return errors.Join(rows.Err(), rows.Close(), supersessionContextCurrent(ctx))
}

func erasureBasisReaderEvidenceAssessmentLoad(ctx context.Context, tx erasureBasisReader, predicate string, args ...any) (evidenceAssessmentRow, bool, error) {
	var r evidenceAssessmentRow
	err := tx.QueryRowContext(ctx, "SELECT "+evidenceAssessmentColumns+" FROM evidence_assessments WHERE "+predicate, args...).Scan(&r.EvidenceID, &r.EvidenceVersion, &r.Actor, &r.CommandID, &r.Fingerprint, &r.Kind, &r.Metadata, &r.MetadataHash, &r.Basis, &r.RefsHash, &r.Recorded, &r.BindingHash)
	if current := supersessionContextCurrent(ctx); current != nil {
		return r, false, current
	}
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func erasureBasisReaderEvidenceAssessmentWitnesses(ctx context.Context, tx erasureBasisReader, q domain.EvidenceAssessment) error {
	rows, err := tx.QueryContext(ctx, `SELECT root_evidence_id,root_version FROM evidence_assessment_basis WHERE assessed_evidence_id=? ORDER BY root_evidence_id LIMIT 17`, q.EvidenceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var ref domain.EvidenceRootReference
		if err = rows.Scan(&ref.EvidenceID, &ref.EvidenceVersion); err != nil {
			return err
		}
		if i >= len(q.IndependentOf) || ref != q.IndependentOf[i] {
			return knowledgeNotFound()
		}
		i++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if i != len(q.IndependentOf) {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

func erasureBasisReaderKnowledgeInvalidationProof(ctx context.Context, tx erasureBasisReader, m knowledgeMetadata) error {
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	var faulty bool
	err := tx.QueryRowContext(ctx, `SELECT
	 NOT EXISTS(SELECT 1 FROM knowledge_invalidation_projection WHERE knowledge_id=?1 AND revision=?2)
	 OR (SELECT count(*) FROM knowledge_current_dependencies WHERE knowledge_id=?1)<>?3
	 OR (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2)<>?3
	 OR EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2)
	 OR EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2
	 EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=?1)
	 OR EXISTS(SELECT assertion_id FROM knowledge_source_identities WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id FROM knowledge_current_dependencies WHERE knowledge_id=?1)
	 OR EXISTS(SELECT assertion_id FROM knowledge_current_dependencies WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id FROM knowledge_source_identities WHERE knowledge_id=?1)
	 OR EXISTS(SELECT 1 FROM knowledge_invalidation_projection p WHERE p.knowledge_id=?1 AND p.stale=1
	 AND NOT EXISTS(SELECT 1 FROM knowledge_current_dependencies d JOIN assertions a ON a.assertion_id=d.assertion_id
	 WHERE d.knowledge_id=p.knowledge_id AND d.assertion_version<>a.current_version))`, m.id, m.head, m.sourceCount).Scan(&faulty)
	if current := supersessionContextCurrent(ctx); current != nil {
		return current
	}
	if err != nil {
		return err
	}
	if faulty {
		return knowledgeNotFound()
	}
	for _, source := range m.sources {
		b, err := erasureBasisReaderLoadInvalidationBarrier(ctx, tx, source.ref.AssertionID, false)
		if err != nil || b.version != source.current {
			if current := supersessionContextCurrent(ctx); current != nil {
				return current
			}
			return knowledgeNotFound()
		}
	}
	return supersessionContextCurrent(ctx)
}

func erasureBasisReaderKnowledgeLoadParents(ctx context.Context, tx erasureBasisReader, m knowledgeMetadata) ([]domain.KnowledgeParent, error) {
	var count int
	var digest string
	if err := tx.QueryRowContext(ctx, "SELECT parent_count,parents_hash FROM knowledge_parent_bindings WHERE knowledge_id=? AND revision=?", m.id, m.revision).Scan(&count, &digest); err != nil || count < 0 || count > domain.MaxKnowledgeParents {
		return nil, knowledgeNotFound()
	}
	rows, err := tx.QueryContext(ctx, "SELECT parent_id,parent_revision,role FROM knowledge_parent_edges WHERE knowledge_id=? AND revision=? ORDER BY parent_id LIMIT 17", m.id, m.revision)
	if err != nil {
		return nil, err
	}
	parents := []domain.KnowledgeParent{}
	for rows.Next() {
		var p domain.KnowledgeParent
		if err = rows.Scan(&p.KnowledgeID, &p.Revision, &p.Role); err != nil {
			rows.Close()
			return nil, err
		}
		if domain.ValidateID(p.KnowledgeID) != nil || p.KnowledgeID == m.id || p.Revision < 1 || p.Revision > domain.MaxKnowledgeRevisions || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, p.Role) {
			rows.Close()
			return nil, knowledgeNotFound()
		}
		parents = append(parents, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(parents) != count || knowledgeParentsHash(parents) != digest {
		return nil, knowledgeNotFound()
	}
	// Body/edge agreement is checked only in the authorized body-loading path.
	// Mechanical invalidation and scalar retries must never query body columns.
	return parents, supersessionContextCurrent(ctx)
}

func erasureBasisReaderLoadInvalidationBarrier(ctx context.Context, tx erasureBasisReader, id string, proveCohort bool) (invalidationBarrier, error) {
	var b invalidationBarrier
	if err := supersessionContextCurrent(ctx); err != nil {
		return b, err
	}
	var actual int
	err := tx.QueryRowContext(ctx, `SELECT b.source_version,b.dependents,b.cursor,b.pending,b.recorded_at,a.current_version
	 FROM knowledge_dependency_barriers b JOIN assertions a ON a.assertion_id=b.assertion_id WHERE b.assertion_id=?`, id).
		Scan(&b.version, &b.dependents, &b.cursor, &b.pending, &b.recorded, &actual)
	if current := supersessionContextCurrent(ctx); current != nil {
		return b, current
	}
	if err != nil || actual != b.version || b.version < 1 || b.version > 1024 || b.dependents < 1 || b.dependents > domain.MaxKnowledgePerStore || b.cursor != "" && domain.ValidateID(b.cursor) != nil {
		return b, knowledgeNotFound()
	}
	if proveCohort {
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=?1
		 UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=?1)`, id).Scan(&count)
		if current := supersessionContextCurrent(ctx); current != nil {
			return b, current
		}
		if err != nil || count != b.dependents {
			return b, knowledgeNotFound()
		}
	}
	return b, nil
}

func erasureBasisReaderLoadProcedureEnvironment(ctx context.Context, q erasureBasisReader, project string) (int, error) {
	var revision, count, last int
	err := q.QueryRowContext(ctx, `SELECT h.revision,(SELECT count(*) FROM procedure_environment_commands c WHERE c.project=h.project),(SELECT max(revision) FROM procedure_environment_commands c WHERE c.project=h.project) FROM procedure_environment_heads h WHERE project=?`, project).Scan(&revision, &count, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if revision < 1 || revision > domain.MaxProcedureEnvironmentRevision || count != revision || last != revision {
		return 0, procedureEnvironmentUnavailable()
	}
	return revision, nil
}

func erasureBasisReaderLoadSelectionEventMetadata(ctx context.Context, tx erasureBasisReader, id string) (selectionEventMetadata, error) {
	m := selectionEventMetadata{EvidenceID: id}
	err := tx.QueryRowContext(ctx, `SELECT e.evidence_version,e.trusted_source,e.claimed_actor,e.statement_kind,e.memberships,e.occurred_at,e.observed_at,e.valid_at,e.privacy_class,e.retention_class
	 FROM evidence_records e JOIN intake_events i ON i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at WHERE e.evidence_id=?`, id).
		Scan(&m.EvidenceVersion, &m.TrustedSource, &m.ClaimedActor, &m.StatementKind, &m.Memberships, &m.Occurred, &m.Observed, &m.Valid, &m.Privacy, &m.Retention)
	if current := supersessionContextCurrent(ctx); current != nil {
		return m, current
	}
	if err != nil {
		return m, knowledgeNotFound()
	}
	return m, m.validate()
}

func erasureBasisReaderRebuildReferences(ctx context.Context, tx erasureBasisReader, principal, command string) (string, []rebuildReference, error) {
	var manifest string
	if err := tx.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_sets
	 WHERE principal=? AND command_id=?`, principal, command).Scan(&manifest); err != nil {
		return "", nil, erasureNotFound()
	}
	if len(manifest) > 8192 {
		return "", nil, erasureBound()
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_kind,source_id,source_revision FROM knowledge_rebuild_references
	 WHERE principal=? AND command_id=? ORDER BY source_kind,source_id,source_revision LIMIT 34`, principal, command)
	if err != nil {
		return "", nil, err
	}
	var refs []rebuildReference
	for rows.Next() {
		var r rebuildReference
		if err = rows.Scan(&r.Kind, &r.ID, &r.Revision); err != nil {
			break
		}
		if !slices.Contains([]string{"assertion", "knowledge"}, r.Kind) || domain.ValidateID(r.ID) != nil || r.Revision < 1 || r.Revision > domain.MaxKnowledgeRevisions {
			err = erasureNotFound()
			break
		}
		refs = append(refs, r)
		if len(refs) > 33 {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return "", nil, err
	}
	raw, _ := json.Marshal(refs)
	if len(refs) < 2 || string(raw) != manifest {
		return "", nil, erasureNotFound()
	}
	return manifest, refs, nil
}

func erasureBasisReaderRepresentationBody(ctx context.Context, tx erasureBasisReader, r representationRow, b representationBinding) (domain.RepresentationBody, error) {
	var body domain.RepresentationBody
	var raw string
	if err := representationFault("before_body"); err != nil {
		return body, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT body FROM representations WHERE representation_id=? AND length(CAST(body AS BLOB))<=?`, r.id, domain.MaxRepresentationBodyBytes).Scan(&raw); err != nil || knowledgeHash([]byte(raw)) != r.bodyHash || json.Unmarshal([]byte(raw), &body) != nil {
		return body, representationUnavailable()
	}
	canonical, _ := json.Marshal(body)
	if !bytes.Equal(canonical, []byte(raw)) || len(body.Summary) != len(b.Sources) || len(body.Detail) != len(b.Sources) {
		return body, representationUnavailable()
	}
	bytesRead := 0
	for i, source := range b.Sources {
		detail := body.Detail[i]
		summary := body.Summary[i]
		if detail.Source != source.Reference || summary.Source != source.Reference || knowledgeHash(detail.Envelope) != source.EnvelopeHash {
			return body, representationUnavailable()
		}
		exact, _, err := representationProjection(source.Reference, detail.Envelope, source.TrustedSource, summary.StatementKind)
		left, _ := json.Marshal(exact)
		right, _ := json.Marshal(summary)
		if err != nil || !bytes.Equal(left, right) {
			return body, representationUnavailable()
		}
		bytesRead += len(detail.Envelope)
	}
	summary, _ := json.Marshal(body.Summary)
	detail, _ := json.Marshal(body.Detail)
	if bytesRead != b.Receipt.SourceBytes || len(summary) != b.Receipt.SummaryBytes || len(detail) != b.Receipt.DetailBytes {
		return body, representationUnavailable()
	}
	return body, nil
}

func erasureBasisReaderRepresentationLoad(ctx context.Context, tx erasureBasisReader, where string, args ...any) (representationRow, bool, error) {
	var r representationRow
	err := tx.QueryRowContext(ctx, `SELECT representation_id,knowledge_id,revision,actor,command_id,fingerprint,body_hash,binding_hash,recorded_at FROM representations WHERE `+where, args...).Scan(&r.id, &r.knowledge, &r.revision, &r.actor, &r.command, &r.fingerprint, &r.bodyHash, &r.bindingHash, &r.recorded)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if domain.ValidateID(r.id) != nil || domain.ValidateID(r.knowledge) != nil || r.command != r.id || r.revision < 1 || r.revision > domain.MaxKnowledgeRevisions || !scopepolicy.Text(r.actor) || len(r.actor) > 256 || !cutoverHashValid(r.fingerprint) || !cutoverHashValid(r.bodyHash) || !cutoverHashValid(r.bindingHash) || !selectionEventTime(r.recorded) {
		return r, false, representationUnavailable()
	}
	return r, true, nil
}

func erasureBasisReaderRepresentationWitnessReferences(ctx context.Context, tx erasureBasisReader, r representationRow, m knowledgeMetadata, equal func(domain.KnowledgeEvidenceReference, domain.KnowledgeEvidenceReference) bool) (representationBinding, error) {
	var b representationBinding
	var intentRaw, bindingRaw, bindingHash string
	if err := representationFault("before_witness"); err != nil {
		return b, err
	}
	err := tx.QueryRowContext(ctx, `SELECT intent,binding,binding_hash FROM representation_derivations WHERE representation_id=? AND length(CAST(intent AS BLOB))<=16384 AND length(CAST(binding AS BLOB))<=32768`, r.id).Scan(&intentRaw, &bindingRaw, &bindingHash)
	if err != nil || bindingHash != r.bindingHash || knowledgeHash([]byte(bindingRaw)) != r.bindingHash || json.Unmarshal([]byte(bindingRaw), &b) != nil {
		return b, representationUnavailable()
	}
	canonical, _ := json.Marshal(b)
	var intent knowledgeIntent
	var request domain.RepresentationBuild
	if !bytes.Equal(canonical, []byte(bindingRaw)) || json.Unmarshal([]byte(intentRaw), &intent) != nil || json.Unmarshal(intent.Request, &request) != nil {
		return b, representationUnavailable()
	}
	request, err = domain.NormalizeRepresentationBuild(request)
	if err != nil {
		return b, representationUnavailable()
	}
	normalIntent, fp, err := knowledgeRequest(r.actor, &intent.Selector, "build_representation", request)
	if err != nil || !bytes.Equal(normalIntent, []byte(intentRaw)) || fp != r.fingerprint || request.CommandID != r.command || request.KnowledgeID != r.knowledge || request.ExpectedRevision != r.revision || request.Budget != b.Budget {
		return b, representationUnavailable()
	}
	q := b.Receipt
	if b.Actor != r.actor || b.Fingerprint != r.fingerprint || b.KnowledgeBodyHash != m.bodyHash || b.SourcesHash != m.sourcesHash || b.BodyHash != r.bodyHash || q.Version != domain.RepresentationVersion || q.RepresentationID != r.id || q.KnowledgeID != r.knowledge || q.Revision != r.revision || q.PolicyID != domain.RepresentationPolicyID || q.PolicyVersion != domain.RepresentationPolicyVersion || q.RecordedAt != time.UnixMicro(r.recorded).UTC() || q.SourceReads != len(m.sources) || q.SourceReads < 1 || q.SourceReads > b.Budget.SourceReads || q.SourceBytes < 1 || q.SourceBytes > b.Budget.SourceBytes || q.SummaryBytes < 1 || q.DetailBytes < 1 || q.SizeSavings != q.DetailBytes-q.SummaryBytes || q.RebuildCount < 1 || q.RebuildCount > domain.MaxRepresentationsPerStore || len(b.Sources) != len(m.sources) {
		return b, representationUnavailable()
	}
	refs := knowledgeSourceViews(m)
	for i, source := range b.Sources {
		if !equal(source.Reference, representationReference(refs[i])) || !cutoverHashValid(source.EnvelopeHash) {
			return b, representationUnavailable()
		}
		// Retention replaces only the payload. Its original fingerprint and
		// trusted namespace remain immutable, so lookup needs no hydration.
		var fingerprint, trusted string
		if err := tx.QueryRowContext(ctx, `SELECT i.fingerprint,i.source_namespace FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE e.evidence_id=? AND e.trusted_source=i.source_namespace`, source.Reference.EvidenceID).Scan(&fingerprint, &trusted); err != nil || fingerprint != source.EnvelopeHash || trusted != source.TrustedSource {
			return b, representationUnavailable()
		}
	}
	return b, nil
}

func erasureBasisReaderSelectionEventRoots(ctx context.Context, tx erasureBasisReader, r selectionEventRow, refs []domain.KnowledgeEvidenceReference) error {
	want := map[string]bool{}
	for _, ref := range refs {
		if ref.EvidenceID == r.EvidenceID {
			return knowledgeNotFound()
		}
		want[ref.EvidenceID] = true
	}
	rows, err := tx.QueryContext(ctx, "SELECT root_evidence_id,root_version FROM selection_event_roots WHERE event_evidence_id=? ORDER BY root_evidence_id LIMIT 17", r.EvidenceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id string
		var version int
		if err = rows.Scan(&id, &version); err != nil {
			return err
		}
		if !want[id] || version != 1 {
			return knowledgeNotFound()
		}
		delete(want, id)
		count++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(want) != 0 || count < 1 || count > 16 {
		return knowledgeNotFound()
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	var recursive bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM selection_event_roots WHERE root_evidence_id=?1)
	 OR EXISTS(SELECT 1 FROM selection_event_roots r JOIN selection_events e ON e.evidence_id=r.root_evidence_id WHERE r.event_evidence_id=?1)`, r.EvidenceID).Scan(&recursive)
	if err != nil {
		return err
	}
	if recursive {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

func erasureBasisReaderSoloPayloadMetadata(ctx context.Context, tx erasureBasisReader, id string) (soloPayload, []soloRetainedSource, error) {
	var p soloPayload
	p.ID = id
	err := tx.QueryRowContext(ctx, `SELECT p.core_id,p.principal,p.project_scope,p.policy_epoch,p.payload_state,p.content_digest,p.admitted_at,s.source_count,s.sources_digest
	 FROM solo_payloads p JOIN solo_payload_seals s ON s.payload_id=p.payload_id WHERE p.payload_id=?`, id).
		Scan(&p.Core, &p.Principal, &p.Project, &p.Epoch, &p.State, &p.Digest, &p.At, &p.SourceCount, &p.SourcesDigest)
	if err != nil || domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(p.Core) != nil || !scopepolicy.Text(p.Principal) ||
		!scopepolicy.ScopeID(p.Project) || p.Epoch < 1 || p.At < 1 || !validSHA256(p.Digest) || !validSHA256(p.SourcesDigest) ||
		p.SourceCount < 0 || p.SourceCount > 256 || (p.State != "present" && p.State != "receipt_redacted") {
		return p, nil, erasureNotFound()
	}
	var sources []soloRetainedSource
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT s.target_ref_id,s.revision,s.role,t.target_kind,coalesce(t.target_id,''),coalesce(t.project_scope,''),coalesce(t.state_kind,''),coalesce(t.entity_id,'')
	 FROM solo_payload_sources s LEFT JOIN solo_targets t ON t.target_ref_id=s.target_ref_id
	 WHERE s.payload_id=? ORDER BY s.target_ref_id,s.revision,s.role`, 256, func(rows erasureBasisRows) error {
		var source soloRetainedSource
		if e := rows.Scan(&source.TargetRefID, &source.Revision, &source.Role, &source.Target.Kind, &source.Target.ID, &source.Target.ProjectScope, &source.Target.StateKind, &source.Target.EntityID); e != nil {
			return e
		}
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || source.Target.Validate() != nil ||
			(source.Role != "privacy" && source.Role != "support") ||
			(len(sources) > 0 && compareSoloPayloadSource(sources[len(sources)-1].soloPayloadSource, source.soloPayloadSource) >= 0) {
			return erasureNotFound()
		}
		sources = append(sources, source)
		return nil
	}, id)
	if err != nil {
		return p, nil, err
	}
	declarations := make([]soloPayloadSource, 0, len(sources))
	for _, source := range sources {
		declarations = append(declarations, source.soloPayloadSource)
	}
	raw, err := json.Marshal(declarations)
	if err != nil || len(sources) != p.SourceCount || soloDigest(raw) != p.SourcesDigest {
		return p, nil, erasureNotFound()
	}
	if p.State == "receipt_redacted" {
		var valid bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payload_redactions m
		 JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind='solo_payload' AND o.object_id=m.payload_id AND o.object_revision=1
		 JOIN erasure_receipts r ON r.receipt_id=m.receipt_id WHERE m.payload_id=? AND m.original_digest=? AND o.binding_hash=? AND r.core_id=?
		 AND r.policy_epoch>=? AND m.redacted_at>=?)`, id, p.Digest, p.Digest, p.Core, p.Epoch, p.At).Scan(&valid)
		if err != nil || !valid {
			return p, nil, erasureNotFound()
		}
	}
	return p, sources, nil
}

func erasureBasisReaderStateIntakeIdentity(ctx context.Context, q erasureBasisReader, receipt string) (stateIntakeMetadata, error) {
	var m stateIntakeMetadata
	m.Receipt = receipt
	var sequence, observed, admitted, outbox int64
	var event, fingerprint, authorityFingerprint, authorityProject string
	var effectSequence, effectRevision sql.NullInt64
	var effectProject, effectKind, effectEntity, effectFingerprint sql.NullString
	var delivered sql.NullInt64
	var outcome sql.NullString
	err := q.QueryRowContext(ctx, `SELECT m.sequence,m.project_scope,m.kind,m.entity_id,m.revision,m.fingerprint,
        a.principal,a.policy_epoch,e.rowid,e.event_type,e.fingerprint,a.fingerprint,a.project_scope,e.observed_at,a.admitted_at,o.sequence,
        f.sequence,f.project_scope,f.kind,f.entity_id,f.revision,f.fingerprint,o.delivered_at,f.outcome
        FROM state_intake_identities m JOIN intake_events e ON e.receipt_id=m.receipt_id
        JOIN state_authority a ON a.receipt_id=m.receipt_id
        JOIN intake_outbox o ON o.receipt_id=m.receipt_id AND o.consumer='state'
        LEFT JOIN state_effects f ON f.receipt_id=m.receipt_id WHERE m.receipt_id=?`, receipt).
		Scan(&m.Sequence, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Fingerprint, &m.Principal, &m.Epoch,
			&sequence, &event, &fingerprint, &authorityFingerprint, &authorityProject, &observed, &admitted, &outbox,
			&effectSequence, &effectProject, &effectKind, &effectEntity, &effectRevision, &effectFingerprint, &delivered, &outcome)
	if err != nil {
		if err == sql.ErrNoRows {
			return m, domain.Fail("not_available", "State intake identity is unavailable")
		}
		return m, err
	}
	// Compensation identities exist only for already committed accepted effects.
	// This metadata allowance never authenticates an inverse body: its reader
	// must prove the retained command/manifest after the erasure gates.
	compensation := event == "state.compensation/1" && effectSequence.Valid && delivered.Valid && delivered.Int64 > 0 && outcome.String == "accepted"
	if !m.valid() || m.Sequence != sequence || outbox != sequence || (event != "state.change/1" && !compensation) ||
		m.Fingerprint != fingerprint || authorityFingerprint != fingerprint || authorityProject != m.Project || admitted <= 0 || admitted != observed ||
		effectSequence.Valid && (effectSequence.Int64 != sequence || effectProject.String != m.Project ||
			effectKind.String != m.Kind || effectEntity.String != m.Entity || effectRevision.Int64 != m.Revision || effectFingerprint.String != fingerprint) {
		return m, domain.Fail("not_available", "State intake identity is unbound")
	}
	return m, authorizationContextError(ctx)
}

func erasureBasisReaderTemporalLoadSource(ctx context.Context, tx erasureBasisReader, ref domain.TemporalReference) (info temporalSource, retErr error) {
	info = temporalSource{Ref: ref}
	var supporting, opposing string
	err := tx.QueryRowContext(ctx, `SELECT v.evidence_id,e.memberships,e.observed_at,v.created_at,a.current_version,v.supporting_roots,v.opposing_roots
		FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN evidence_records e ON e.evidence_id=v.evidence_id
		WHERE v.assertion_id=? AND v.version=?`, ref.AssertionID, ref.Version).
		Scan(&info.EvidenceID, &info.Scopes, &info.Observed, &info.Created, &info.Current, &supporting, &opposing)
	if errors.Is(err, sql.ErrNoRows) {
		return info, temporalNotFound()
	}
	if err != nil {
		return info, err
	}
	// v1 does not invent authority for future multi-root Assertion formats.
	var roots []struct {
		EvidenceID string `json:"evidence_id"`
		Version    int    `json:"version"`
	}
	var opponents []json.RawMessage
	if json.Unmarshal([]byte(supporting), &roots) != nil || json.Unmarshal([]byte(opposing), &opponents) != nil ||
		len(roots) != 1 || roots[0].EvidenceID != info.EvidenceID || roots[0].Version != 1 || len(opponents) != 0 {
		return info, temporalNotFound()
	}
	return info, nil
}

func erasureBasisReaderTemporalSegments(ctx context.Context, tx erasureBasisReader, id string, revision int) (segments []domain.TemporalSegment, retErr error) {
	rows, err := tx.QueryContext(ctx, `SELECT segment_id,assertion_id,assertion_version,valid_from,valid_until,review_due FROM temporal_segments WHERE timeline_id=? AND revision=? ORDER BY ordinal LIMIT 65`, id, revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	segments = []domain.TemporalSegment{}
	for rows.Next() {
		var segment domain.TemporalSegment
		var from, until, due sql.NullInt64
		if err = rows.Scan(&segment.ID, &segment.Source.AssertionID, &segment.Source.Version, &from, &until, &due); err != nil {
			return nil, err
		}
		segment.ValidFrom, segment.ValidUntil, segment.ReviewDue = temporalOptional(from), temporalOptional(until), temporalOptional(due)
		segments = append(segments, segment)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(segments) < 1 || len(segments) > domain.MaxTemporalSegments {
		return nil, domain.Fail("storage_error", "temporal frame is unavailable")
	}
	return segments, nil
}
