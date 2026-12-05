package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Synchronous publication holds the reserved sole DB connection and TX through
// the sink. Source writers use RLock too; releasing the connection early would
// let a correction commit between source proof and actual body publication.
func (s *Store) DeliverKnowledge(parent context.Context, principal string, selector *scopepolicy.Selector, query domain.KnowledgeQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a Knowledge publication sink is required")
	}
	return s.deliverKnowledgeView(parent, principal, selector, query, false, func(work context.Context, payload []byte, _ domain.KnowledgeView, _ []domain.EvidenceArtifactReference) error {
		return sink(work, payload)
	}, nil)
}

// DeliverKnowledgeExplanation is DeliverKnowledge for the Solo explain of a
// knowledge target: the sink receives the typed view and the artifact
// references of the source Evidence, read under the same fence.
func (s *Store) DeliverKnowledgeExplanation(parent context.Context, principal string, selector *scopepolicy.Selector, query domain.KnowledgeQuery, sink func(context.Context, domain.KnowledgeView, []domain.EvidenceArtifactReference) error) error {
	if sink == nil {
		return domain.Invalid("a Knowledge publication sink is required")
	}
	return s.deliverKnowledgeView(parent, principal, selector, query, true, func(work context.Context, _ []byte, view domain.KnowledgeView, artifacts []domain.EvidenceArtifactReference) error {
		return sink(work, view, artifacts)
	}, nil)
}

func (s *Store) deliverKnowledgeView(parent context.Context, principal string, selector *scopepolicy.Selector, query domain.KnowledgeQuery, withArtifacts bool, sink func(context.Context, []byte, domain.KnowledgeView, []domain.EvidenceArtifactReference) error, audit *knowledgeAuditCall) (retErr error) {
	query, err := domain.NormalizeKnowledgeQuery(query)
	if err != nil {
		return err
	}
	if audit == nil {
		if _, _, err = knowledgeRequest(principal, selector, "get", query); err != nil {
			return err
		}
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
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	var actor knowledgeAuditActor
	var auditAccess knowledgeAccess
	if audit != nil {
		actor, auditAccess, err = s.knowledgeAuditAuthority(ctx, transaction.tx, principal, *audit)
		if err != nil {
			return err
		}
		principal = actor.owner
		ctx = context.WithValue(ctx, clientProjectReadKey{}, audit.request.Project)
	}
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, query.KnowledgeID, query.Revision)
	if err != nil {
		return err
	}
	access, err := s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "get", query.Revision != 0)
	if err != nil {
		return err
	}
	if audit != nil {
		access.decisions = append(access.decisions, auditAccess.decisions...)
		if auditAccess.expires.Before(access.expires) {
			access.expires = auditAccess.expires
		}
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
	view := domain.KnowledgeView{Version: 1, KnowledgeID: m.id, Revision: m.revision, Role: domain.RoleKnowledge, Status: m.status, Freshness: "current", RecordedAt: time.UnixMicro(m.recorded).UTC(), AcceptedBy: m.acceptedBy, Sources: knowledgeSourceViews(m)}
	if json.Unmarshal([]byte(m.members), &view.Memberships) != nil {
		return knowledgeNotFound()
	}
	if audit != nil {
		view.Memberships = []string{audit.request.Project}
	}
	if query.Revision != 0 {
		view.Freshness = "historical"
	} else if !knowledgeSourcesCurrent(m) {
		view.Freshness = "stale"
	}
	// A stale read touches no protected column. A stale proposal cannot be
	// accepted, so it has no review report either.
	if view.Freshness != "stale" && (audit == nil || view.Status == "accepted") {
		body, _, err := knowledgeLoadBody(work, transaction, access, m)
		if err != nil {
			return err
		}
		view.Body = &body
		if view.RoleDowngrades, view.ProtectedChanges, err = knowledgeReviewFlags(work, transaction.tx, m, body); err != nil {
			return transaction.contextError(err)
		}
		view.Review = knowledgeReviewMarker(view.RoleDowngrades, view.ProtectedChanges)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return err
	}
	var artifacts []domain.EvidenceArtifactReference
	if withArtifacts {
		if artifacts, err = knowledgeArtifacts(work, transaction.tx, m); err != nil {
			return transaction.contextError(err)
		}
	}
	var payload []byte
	var delivery *domain.KnowledgeAuditDelivery
	if audit != nil {
		payload, delivery, err = insertKnowledgeAuditDelivery(work, transaction.tx, audit, actor, view)
	} else {
		payload, err = json.Marshal(view)
	}
	if err != nil {
		return err
	}
	if len(payload) > domain.MaxKnowledgeOutput {
		return knowledgeSaturated()
	}
	if err = knowledgeFault("before_publish"); err != nil {
		return err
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
	if delivery != nil {
		// Reserve durable metadata before publication. Retain the sole connection
		// through the sink so a source writer cannot overtake this publication.
		if err = transaction.commit(); err != nil {
			return err
		}
		if err = sink(work, payload, view, artifacts); err != nil {
			// A failed sink may have sent partial bytes; this remains unconfirmed.
			return transaction.contextError(err)
		}
		if err = transaction.close(); err != nil {
			return err
		}
		return s.confirmKnowledgeAuditPublication(ctx, *audit, actor, *delivery)
	}
	// No db-pool calls or TX release may appear above the actual sink.
	if err = sink(work, payload, view, artifacts); err != nil {
		return transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return err
	}
	if err = transaction.close(); err != nil {
		return err
	}
	// A correction after connection release is a later operation. Do not pretend
	// this acknowledgement guarantees that already-delivered content stays fresh.
	return transaction.check()
}
