package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// TASK-114 seams stay private and never persist content-bearing diagnostics.
var representationFaultSeam func(string) error

func representationFault(phase string) error {
	if representationFaultSeam != nil {
		return representationFaultSeam(phase)
	}
	return nil
}

func representationUnavailable() error {
	return domain.Fail("not_available", "representation is unavailable")
}

type representationRow struct {
	id, knowledge, actor, command, fingerprint, bodyHash, bindingHash string
	revision                                                          int
	recorded                                                          int64
}

type representationSource struct {
	Reference     domain.KnowledgeEvidenceReference `json:"reference"`
	EnvelopeHash  string                            `json:"envelope_hash"`
	TrustedSource string                            `json:"trusted_source"`
}

type representationBinding struct {
	Actor             string                       `json:"actor"`
	Fingerprint       string                       `json:"fingerprint"`
	KnowledgeBodyHash string                       `json:"knowledge_body_hash"`
	SourcesHash       string                       `json:"sources_hash"`
	BodyHash          string                       `json:"body_hash"`
	Budget            domain.RepresentationBudget  `json:"budget"`
	Receipt           domain.RepresentationReceipt `json:"receipt"`
	Sources           []representationSource       `json:"sources"`
}

// These scalar rows contain no source payload, derivation or scoped receipt.
func representationLoad(ctx context.Context, tx *sql.Tx, where string, args ...any) (representationRow, bool, error) {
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

func representationReference(r domain.KnowledgeEvidenceReference) domain.KnowledgeEvidenceReference {
	r.Retention = nil
	r.Retracted = false
	r.PayloadAvailability = ""
	return r
}

func representationLinks(m knowledgeMetadata) []domain.KnowledgeEvidenceReference {
	refs := knowledgeSourceViews(m)
	for i := range refs {
		refs[i].PayloadAvailability = "original"
		if refs[i].Retention != nil {
			refs[i].PayloadAvailability = "source_retained"
		}
	}
	return refs
}

// Both GET and WRITE decisions are required; WRITE alone does not prove GET of
// the selected Knowledge. All roots and ancestors participate in the GET proof.
func (s *Store) representationProof(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, id string, revision int, write bool) (knowledgeMetadata, error) {
	m, err := loadKnowledgeMetadata(a.ctx, tx, id, revision)
	if err != nil {
		return m, err
	}
	issued, err := s.knowledgeAuthority(a.ctx, tx, actor, selector, m, "get", false)
	if err != nil {
		return m, err
	}
	if err = a.merge(tx, issued); err != nil {
		return m, err
	}
	if write {
		issued, err = s.knowledgeAuthority(a.ctx, tx, actor, selector, m, "write", false)
		if err != nil {
			return m, err
		}
		if err = a.merge(tx, issued); err != nil {
			return m, err
		}
	}
	if m.head != revision || m.status != "accepted" || !knowledgeSourcesCurrent(m) {
		return m, representationUnavailable()
	}
	return m, nil
}

func representationFresh(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) error {
	var head int
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM knowledge_heads WHERE knowledge_id=?", m.id).Scan(&head); err != nil || head != m.revision {
		return representationUnavailable()
	}
	if err := knowledgeRecheckHeads(ctx, tx, m); err != nil {
		return err
	}
	return nil
}

func representationOriginals(ctx context.Context, tx *sql.Tx, m knowledgeMetadata, allowRetained bool) error {
	for _, source := range m.sources {
		var retelling bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=?1) OR EXISTS(SELECT 1 FROM selection_event_roots WHERE event_evidence_id=?1)`, source.evidence).Scan(&retelling); err != nil {
			return err
		}
		if retelling || source.withdrawn && source.ref.Role != "reference_only" || source.retracted || (!allowRetained && source.retention != nil) {
			return representationUnavailable()
		}
	}
	return nil
}

func representationProjection(ref domain.KnowledgeEvidenceReference, raw []byte, trusted, kind string) (domain.RepresentationSummaryEntry, domain.RepresentationDetailEntry, error) {
	var summary domain.RepresentationSummaryEntry
	var detail domain.RepresentationDetailEntry
	p, err := intake.Parse(raw)
	if err != nil || !bytes.Equal(p.Canonical, raw) || !scopepolicy.Text(trusted) {
		return summary, detail, representationUnavailable()
	}
	switch kind {
	case "unknown", "observation", "proposal", "decision", "hypothesis", "correction":
	default:
		return summary, detail, representationUnavailable()
	}
	expectedKind := "unknown"
	if p.Envelope.EventType == "client.note/2" {
		var note struct {
			StatementKind string `json:"statement_kind"`
		}
		if json.Unmarshal(p.Envelope.Payload, &note) != nil {
			return summary, detail, representationUnavailable()
		}
		expectedKind = note.StatementKind
	}
	if kind != expectedKind {
		return summary, detail, representationUnavailable()
	}
	actor, _ := json.Marshal(p.Envelope.Actor)
	provenance, _ := json.Marshal(p.Envelope.Provenance)
	summary = domain.RepresentationSummaryEntry{Source: ref, EventType: p.Envelope.EventType, TrustedSource: trusted, StatementKind: kind, Actor: actor, OccurredAt: p.Envelope.OccurredAt, Provenance: provenance, Payload: p.Envelope.Payload}
	if p.Envelope.Reference != nil {
		summary.Reference, _ = json.Marshal(p.Envelope.Reference)
	}
	detail = domain.RepresentationDetailEntry{Source: ref, Envelope: append(json.RawMessage(nil), raw...)}
	return summary, detail, nil
}

func representationView(m knowledgeMetadata, b representationBinding, body domain.RepresentationBody, tier string) domain.RepresentationView {
	v := domain.RepresentationView{Version: domain.RepresentationVersion, Tier: tier, Receipt: b.Receipt, Sources: representationLinks(m)}
	if tier == domain.RepresentationSummary {
		v.Summary = body.Summary
	}
	if tier == domain.RepresentationDetail {
		v.Detail = body.Detail
	}
	return v
}

func representationEncode(v domain.RepresentationView, budget domain.RepresentationBudget) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > budget.OutputBytes || len(raw) > domain.MaxRepresentationOutputBytes {
		return nil, knowledgeSaturated()
	}
	return raw, nil
}

// Only called after complete authority. Lookup reads the witness and availability,
// never the body or original source Envelope.
func representationWitness(ctx context.Context, tx *sql.Tx, r representationRow, m knowledgeMetadata) (representationBinding, error) {
	return representationWitnessReferences(ctx, tx, r, m, func(a, b domain.KnowledgeEvidenceReference) bool { return a == b })
}

func representationWitnessReferences(ctx context.Context, tx *sql.Tx, r representationRow, m knowledgeMetadata, equal func(domain.KnowledgeEvidenceReference, domain.KnowledgeEvidenceReference) bool) (representationBinding, error) {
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

func representationBody(ctx context.Context, tx *sql.Tx, r representationRow, b representationBinding) (domain.RepresentationBody, error) {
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

func (s *Store) BuildRepresentation(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.RepresentationBuild, admit scopepolicy.Admission) (_ domain.RepresentationReceipt, retErr error) {
	var zero domain.RepresentationReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete representation admission is required")
	}
	request, err := domain.NormalizeRepresentationBuild(request)
	if err != nil {
		return zero, err
	}
	intent, fp, err := knowledgeRequest(actor, selector, "build_representation", request)
	if err != nil {
		return zero, err
	}
	if len(intent) > 16384 {
		return zero, knowledgeSaturated()
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	m, err := s.representationProof(&a, tx.tx, actor, selector, request.KnowledgeID, request.ExpectedRevision, true)
	if err != nil {
		return zero, err
	}
	r, found, err := representationLoad(a.ctx, tx.tx, "representation_id=?", request.CommandID)
	if err != nil {
		return zero, err
	}
	stored := m
	if found {
		stored, err = s.representationProof(&a, tx.tx, actor, selector, r.knowledge, r.revision, true)
		if err != nil {
			return zero, err
		}
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = representationFault("after_decision"); err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = representationOriginals(work, tx.tx, m, false); err != nil {
		return zero, err
	}
	if err = representationFresh(work, tx.tx, m); err != nil {
		return zero, err
	}
	var b representationBinding
	if found {
		if err = representationOriginals(work, tx.tx, stored, false); err != nil {
			return zero, err
		}
		if err = representationFresh(work, tx.tx, stored); err != nil {
			return zero, err
		}
		b, err = representationWitness(work, tx.tx, r, stored)
		if err != nil {
			return zero, err
		}
		if r.actor != actor || r.fingerprint != fp {
			return zero, domain.Fail("conflict", "representation command changed")
		}
		if _, err = representationBody(work, tx.tx, r, b); err != nil {
			return zero, err
		}
	} else {
		var own, all, rebuild int
		err = tx.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM representations WHERE actor=?),(SELECT count(*) FROM representations),(SELECT count(*) FROM representations WHERE knowledge_id=?)`, actor, m.id).Scan(&own, &all, &rebuild)
		if err != nil {
			return zero, tx.contextError(err)
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if own >= domain.MaxRepresentationsPerActor || all >= domain.MaxRepresentationsPerStore || len(m.sources) > request.Budget.SourceReads {
			return zero, knowledgeSaturated()
		}
		// Validate the selected Knowledge body/witness after authority, but never
		// summarize its conclusion in place of original Evidence.
		if _, _, err = knowledgeLoadBody(work, tx, a.access, m); err != nil {
			return zero, err
		}
		body := domain.RepresentationBody{Summary: []domain.RepresentationSummaryEntry{}, Detail: []domain.RepresentationDetailEntry{}}
		b = representationBinding{Actor: actor, Fingerprint: fp, KnowledgeBodyHash: m.bodyHash, SourcesHash: m.sourcesHash, Budget: request.Budget, Sources: []representationSource{}}
		refs := knowledgeSourceViews(m)
		sourceBytes := 0
		for i, source := range m.sources {
			if err = representationFault("before_source"); err != nil {
				return zero, err
			}
			if err = a.access.current(work, tx.tx, tx); err != nil {
				return zero, err
			}
			var raw, fingerprint, trusted, kind, claimedActor string
			err = tx.tx.QueryRowContext(work, `SELECT i.envelope,i.fingerprint,e.trusted_source,e.statement_kind,e.claimed_actor FROM intake_events i JOIN evidence_records e ON e.evidence_id=i.receipt_id WHERE e.evidence_id=? AND e.trusted_source=i.source_namespace AND length(CAST(i.envelope AS BLOB))<=?`, source.evidence, request.Budget.SourceBytes-sourceBytes).Scan(&raw, &fingerprint, &trusted, &kind, &claimedActor)
			if err != nil || knowledgeHash([]byte(raw)) != fingerprint {
				return zero, representationUnavailable()
			}
			ref := representationReference(refs[i])
			summary, detail, e := representationProjection(ref, []byte(raw), trusted, kind)
			if e != nil || string(summary.Actor) != claimedActor {
				return zero, representationUnavailable()
			}
			sourceBytes += len(raw)
			body.Summary = append(body.Summary, summary)
			body.Detail = append(body.Detail, detail)
			b.Sources = append(b.Sources, representationSource{Reference: ref, EnvelopeHash: fingerprint, TrustedSource: trusted})
		}
		bodyRaw, _ := json.Marshal(body)
		summaryRaw, _ := json.Marshal(body.Summary)
		detailRaw, _ := json.Marshal(body.Detail)
		if len(bodyRaw) > domain.MaxRepresentationBodyBytes {
			return zero, knowledgeSaturated()
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		if !selectionEventTime(now.UnixMicro()) {
			return zero, knowledgeSaturated()
		}
		b.BodyHash = knowledgeHash(bodyRaw)
		b.Receipt = domain.RepresentationReceipt{Version: domain.RepresentationVersion, RepresentationID: request.CommandID, KnowledgeID: m.id, Revision: m.revision, PolicyID: domain.RepresentationPolicyID, PolicyVersion: domain.RepresentationPolicyVersion, SourceReads: len(m.sources), SourceBytes: sourceBytes, SummaryBytes: len(summaryRaw), DetailBytes: len(detailRaw), SizeSavings: len(detailRaw) - len(summaryRaw), RebuildCount: rebuild + 1, RecordedAt: now}
		for _, tier := range []string{domain.RepresentationSummary, domain.RepresentationDetail, domain.RepresentationLookup} {
			if _, err = representationEncode(representationView(m, b, body, tier), b.Budget); err != nil {
				return zero, err
			}
		}
		bindingRaw, _ := json.Marshal(b)
		bindingHash := knowledgeHash(bindingRaw)
		candidate, err := json.Marshal(struct {
			Capability  string          `json:"capability"`
			Intent      json.RawMessage `json:"intent"`
			Body        json.RawMessage `json:"body"`
			Binding     json.RawMessage `json:"binding"`
			BindingHash string          `json:"binding_hash"`
		}{"representation/v1", intent, bodyRaw, bindingRaw, bindingHash})
		if err != nil || len(bindingRaw) > 32768 || len(candidate) > domain.MaxContentBytes {
			return zero, knowledgeSaturated()
		}
		for _, input := range []json.RawMessage{intent, candidate} {
			if err = admitAuthorization(work, admit, input); err != nil {
				return zero, tx.contextError(err)
			}
			if err = a.access.current(work, tx.tx, tx); err != nil {
				return zero, err
			}
		}
		if err = representationFault("before_write"); err != nil {
			return zero, err
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if err = representationFresh(work, tx.tx, m); err != nil {
			return zero, err
		}
		_, err = tx.tx.ExecContext(work, `INSERT INTO representations(representation_id,knowledge_id,revision,actor,command_id,fingerprint,body,body_hash,binding_hash,recorded_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, request.CommandID, m.id, m.revision, actor, request.CommandID, fp, string(bodyRaw), b.BodyHash, bindingHash, now.UnixMicro())
		if err != nil {
			return zero, tx.contextError(err)
		}
		if err = representationFault("after_body_write"); err != nil {
			return zero, err
		}
		_, err = tx.tx.ExecContext(work, `INSERT INTO representation_derivations(representation_id,intent,binding,binding_hash) VALUES(?,?,?,?)`, request.CommandID, string(intent), string(bindingRaw), bindingHash)
		if err != nil {
			return zero, tx.contextError(err)
		}
		if err = representationFault("before_commit"); err != nil {
			return zero, err
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if err = representationFresh(work, tx.tx, m); err != nil {
			return zero, err
		}
		if err = tx.commit(); err != nil {
			return zero, err
		}
		if err = representationFault("after_commit"); err != nil {
			return zero, err
		}
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = representationFault("after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return b.Receipt, nil
}

func (s *Store) DeliverRepresentation(parent context.Context, actor string, selector *scopepolicy.Selector, query domain.RepresentationQuery, sink func(context.Context, []byte) error) (retErr error) {
	if sink == nil {
		return domain.Invalid("a representation publication sink is required")
	}
	query, err := domain.NormalizeRepresentationQuery(query)
	if err != nil {
		return err
	}
	if _, _, err = knowledgeRequest(actor, selector, "deliver_representation", query); err != nil {
		return err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	m, err := s.representationProof(&a, tx.tx, actor, selector, query.KnowledgeID, query.ExpectedRevision, false)
	if err != nil {
		return err
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return err
	}
	if err = representationFault("after_decision"); err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	if err = representationOriginals(work, tx.tx, m, query.Tier == domain.RepresentationLookup); err != nil {
		return err
	}
	if err = representationFresh(work, tx.tx, m); err != nil {
		return err
	}
	r, found, err := representationLoad(work, tx.tx, "knowledge_id=? AND revision=? ORDER BY recorded_at DESC,representation_id DESC LIMIT 1", m.id, m.revision)
	if err != nil {
		return err
	}
	if !found {
		return representationUnavailable()
	}
	b, err := representationWitness(work, tx.tx, r, m)
	if err != nil {
		return err
	}
	var body domain.RepresentationBody
	if query.Tier != domain.RepresentationLookup {
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return err
		}
		body, err = representationBody(work, tx.tx, r, b)
		if err != nil {
			return err
		}
	}
	raw, err := representationEncode(representationView(m, b, body, query.Tier), b.Budget)
	if err != nil {
		return err
	}
	if err = representationFault("before_publish"); err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	if err = representationFresh(work, tx.tx, m); err != nil {
		return err
	}
	if err = sink(work, raw); err != nil {
		return tx.contextError(err)
	}
	return a.access.current(work, tx.tx, tx)
}
