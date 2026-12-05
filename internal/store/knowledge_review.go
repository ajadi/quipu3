package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Review flags of transformations (SOLO-04/05). Every helper here runs only
// after the caller proved read authority for the exact object and all of its
// sources; none of them publishes, and none writes. The texts they read never
// leave this file except as the bounded protected-condition report.

// intakeOriginalParts splits an admitted intake envelope into the statement
// text the consolidation originals use for its event type and the qualified
// metadata lines (repository, commit, branch, execution, status,
// statement_kind, role, tags) they prefix to it. ok is false for an event type
// without a statement text or an empty text.
func intakeOriginalParts(raw string) (text string, details []string, envelope intake.Envelope, payload map[string]json.RawMessage, ok bool) {
	if json.Unmarshal([]byte(raw), &envelope) != nil || len(envelope.Payload) == 0 || json.Unmarshal(envelope.Payload, &payload) != nil {
		return "", nil, envelope, nil, false
	}
	field := "text"
	switch envelope.EventType {
	case "client.note/1", "client.note/2", "conversation.turn/1":
	case "git.commit/1":
		field = "message"
	case "worker.result/1":
		field = "summary"
	default:
		return "", nil, envelope, nil, false
	}
	if json.Unmarshal(payload[field], &text) != nil || strings.TrimSpace(text) == "" {
		return "", nil, envelope, nil, false
	}
	for _, key := range []string{"repository", "commit", "branch", "execution", "status", "statement_kind", "role"} {
		var value string
		if json.Unmarshal(payload[key], &value) == nil {
			details = append(details, key+": "+value)
		}
	}
	if tags, present := payload["tags"]; present {
		details = append(details, "tags: "+string(tags))
	}
	return text, details, envelope, payload, true
}

// assertionVersionText reads one exact Assertion version's statement text, its
// metadata lines and its interpretation. ok is false when the payload is
// unavailable (erased, receipt-only, or without a statement text).
func assertionVersionText(ctx context.Context, tx *sql.Tx, id string, version int) (text, details, interpretation string, ok bool, err error) {
	var raw, evidence string
	err = tx.QueryRowContext(ctx, `SELECT i.envelope,v.interpretation,v.evidence_id FROM assertion_versions v JOIN intake_events i ON i.receipt_id=v.evidence_id WHERE v.assertion_id=? AND v.version=?`, id, version).Scan(&raw, &interpretation, &evidence)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	if erasureIdentityAvailable(ctx, tx, "evidence", evidence) != nil {
		return "", "", interpretation, false, supersessionContextCurrent(ctx)
	}
	info := knowledgeSource{ref: domain.KnowledgeSource{AssertionID: id, Version: version}, evidence: evidence}
	if e := sourceLifecycleMetadata(ctx, tx, &info); e != nil || info.retention != nil || info.lifecycle != nil && info.lifecycle.Operation != "age" {
		return "", "", interpretation, false, supersessionContextCurrent(ctx)
	}
	text, lines, _, _, ok := intakeOriginalParts(raw)
	return text, strings.Join(lines, "\n"), interpretation, ok, nil
}

// soloAssertionProtected is the report of a version's interpretation against
// the statement text it interprets; the note's metadata (tags, status) may be
// repeated but need not be. A version without an interpretation transforms
// nothing and has no report.
func soloAssertionProtected(ctx context.Context, tx *sql.Tx, id string, version int) ([]domain.ProtectedChange, error) {
	text, details, interpretation, ok, err := assertionVersionText(ctx, tx, id, version)
	if err != nil || interpretation == "" {
		return nil, err
	}
	if !ok {
		return []domain.ProtectedChange{{Class: domain.ProtectedUnchecked, Change: "source_unavailable"}}, nil
	}
	return domain.ProtectedChangesAllowing([]string{text}, []string{details, id}, interpretation), nil
}

// knowledgeReviewFlags computes the review members of a proposed derivation:
// role downgrades against the previous revision's stored roles, and the
// protected-condition report of the body against the texts of its substantive
// and unknown-role sources (reference-only sources are not a basis of the
// text; they still restrict disclosure). Accepted revisions have no flags.
func knowledgeReviewFlags(ctx context.Context, tx *sql.Tx, m knowledgeMetadata, body domain.KnowledgeBody) ([]domain.KnowledgeRoleChange, []domain.ProtectedChange, error) {
	if m.status != "proposed" || m.operation != "derive" {
		return nil, nil, nil
	}
	var downgrades []domain.KnowledgeRoleChange
	if m.revision > 1 {
		prior := m
		prior.revision = m.revision - 1
		parents, err := knowledgeLoadParents(ctx, tx, prior)
		if err != nil {
			return nil, nil, err
		}
		rows, err := tx.QueryContext(ctx, "SELECT assertion_id,assertion_version,role FROM knowledge_sources WHERE knowledge_id=? AND revision=? ORDER BY assertion_id LIMIT 17", m.id, prior.revision)
		if err != nil {
			return nil, nil, err
		}
		var sources []domain.KnowledgeSource
		for rows.Next() {
			var s domain.KnowledgeSource
			if err = rows.Scan(&s.AssertionID, &s.Version, &s.Role); err != nil {
				rows.Close()
				return nil, nil, err
			}
			sources = append(sources, s)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, nil, err
		}
		var next []domain.KnowledgeSource
		for _, info := range m.sources {
			next = append(next, info.ref)
		}
		downgrades = domain.KnowledgeRoleDowngrades(sources, parents, next, m.parents)
	}
	// Substantive and unknown-role statements are the basis the body must keep.
	// Metadata, every source and Evidence identifier, and reference-only
	// statements are context the body may cite without introducing them.
	var texts, context []string
	unavailable := false
	for _, info := range m.sources {
		context = append(context, info.ref.AssertionID, info.evidence)
		text, details, interpretation, ok, err := assertionVersionText(ctx, tx, info.ref.AssertionID, info.ref.Version)
		if err != nil {
			return nil, nil, err
		}
		if interpretation != "" {
			text += "\n\n" + interpretation
		}
		context = append(context, details)
		switch {
		case info.ref.Role == "reference_only":
			context = append(context, text)
		case !ok:
			unavailable = true
		default:
			texts = append(texts, text)
		}
	}
	for _, p := range m.parents {
		context = append(context, p.KnowledgeID)
	}
	changes := domain.ProtectedChangesAllowing(texts, context, body.Content)
	if unavailable {
		changes = append(changes, domain.ProtectedChange{Class: domain.ProtectedUnchecked, Change: "source_unavailable"})
	}
	return downgrades, changes, supersessionContextCurrent(ctx)
}

func knowledgeReviewMarker(downgrades []domain.KnowledgeRoleChange, changes []domain.ProtectedChange) string {
	if len(downgrades) > 0 || len(changes) > 0 {
		return "required"
	}
	return ""
}

// DeliverKnowledgeReview publishes the review state of one exact revision
// (zero selects the head) under the same fence as DeliverKnowledge: full get
// authority over the revision and every source, history authority for a
// revision other than the head, and head rechecks before and after the sink.
// The body is read only to compute the report and is never published.
func (s *Store) DeliverKnowledgeReview(parent context.Context, principal string, selector *scopepolicy.Selector, query domain.KnowledgeQuery, sink func(context.Context, domain.KnowledgeReview) error) (retErr error) {
	query, err := domain.NormalizeKnowledgeQuery(query)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("a Knowledge review sink is required")
	}
	if _, _, err = knowledgeRequest(principal, selector, "get", query); err != nil {
		return err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, query.KnowledgeID, query.Revision)
	if err != nil {
		return err
	}
	access, err := s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "get", m.revision != m.head)
	if err != nil {
		return err
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return err
	}
	if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
		return err
	}
	review := domain.KnowledgeReview{KnowledgeID: m.id, Revision: m.revision, Status: m.status, RecordedAt: time.UnixMicro(m.recorded).UTC()}
	// As in DeliverKnowledge, a stale proposal (which cannot be accepted) is
	// reported without reading any protected column.
	if m.status == "proposed" && knowledgeSourcesCurrent(m) {
		body, _, err := knowledgeLoadBody(work, transaction, access, m)
		if err != nil {
			return err
		}
		if review.RoleDowngrades, review.ProtectedChanges, err = knowledgeReviewFlags(work, transaction.tx, m, body); err != nil {
			return transaction.contextError(err)
		}
		review.Review = knowledgeReviewMarker(review.RoleDowngrades, review.ProtectedChanges)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return err
	}
	if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(work, review); err != nil {
		return transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return err
	}
	if err = transaction.close(); err != nil {
		return err
	}
	return transaction.check()
}

// evidenceArtifactReference reads an admitted Evidence's intake envelope and
// returns its supplied artifact references exactly as stored, or nil. The
// caller has already proven read authority for the Evidence.
func evidenceArtifactReference(ctx context.Context, tx epochQuerier, evidence string) (*domain.EvidenceArtifactReference, error) {
	if erasureIdentityAvailable(ctx, tx, "evidence", evidence) != nil {
		return nil, supersessionContextCurrent(ctx)
	}
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE receipt_id=?`, evidence).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var envelope intake.Envelope
	if json.Unmarshal([]byte(raw), &envelope) != nil {
		return nil, nil
	}
	ref := domain.EvidenceArtifactReference{EvidenceID: evidence, ProvenanceReference: envelope.Provenance.Reference}
	if r := envelope.Reference; r != nil {
		ref.Content = &domain.EvidenceContentReference{URI: r.URI, SHA256: r.SHA256, Bytes: r.Bytes, MediaType: r.MediaType}
	}
	if ref.ProvenanceReference == "" && ref.Content == nil {
		return nil, nil
	}
	return &ref, nil
}

// knowledgeArtifacts lists the artifact references of a Knowledge revision's
// source Evidence, sorted by Evidence ID, each at most once.
func knowledgeArtifacts(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) ([]domain.EvidenceArtifactReference, error) {
	var out []domain.EvidenceArtifactReference
	for _, info := range m.sources {
		if slices.ContainsFunc(out, func(r domain.EvidenceArtifactReference) bool { return r.EvidenceID == info.evidence }) {
			continue
		}
		ref, err := evidenceArtifactReference(ctx, tx, info.evidence)
		if err != nil {
			return nil, err
		}
		if ref != nil {
			out = append(out, *ref)
		}
	}
	slices.SortFunc(out, func(a, b domain.EvidenceArtifactReference) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	return out, nil
}
