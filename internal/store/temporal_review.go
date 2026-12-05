package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (s *Store) temporalMaintenanceObject(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, id string, revision int64, operation string) (scopepolicy.Object, error) {
	var root string
	var current int64
	err := tx.QueryRowContext(ctx, "SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?", id).Scan(&root, &current)
	if errors.Is(err, sql.ErrNoRows) || err == nil && current != revision {
		return scopepolicy.Object{}, maintenanceUnavailable()
	}
	if err != nil {
		return scopepolicy.Object{}, err
	}
	segments, err := temporalSegments(ctx, tx, id, int(current))
	if err != nil {
		return scopepolicy.Object{}, err
	}
	_, _, scopes, err := s.temporalAuthority(ctx, tx, principal, selector, id, root, segments, operation)
	if err != nil {
		return scopepolicy.Object{}, maintenanceUnavailable()
	}
	raw, err := json.Marshal(scopes)
	if err != nil {
		return scopepolicy.Object{}, err
	}
	object, err := provenanceObject(id, string(raw))
	object.Revision = current
	return object, err
}

func (s *Store) ScheduleReverification(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.TemporalReviewRequest, registry *maintenance.Registry, admit scopepolicy.Admission) (domain.TemporalReviewReceipt, error) {
	var zero domain.TemporalReviewReceipt
	if domain.ValidateID(request.TimelineID) != nil || domain.ValidateID(request.SegmentID) != nil || request.Revision < 1 || request.Revision > domain.MaxTemporalRevisions ||
		!scopepolicy.Text(principal) || !scopepolicy.Text(request.Handler) || len(request.Handler) > 128 || request.Version < 1 || request.Version > 65535 ||
		len(request.Scopes) < 1 || len(request.Scopes) > 256 || selector == nil || admit == nil {
		return zero, domain.Invalid("invalid reverification request")
	}
	request.Scopes = slices.Clone(request.Scopes)
	sort.Strings(request.Scopes)
	for i, scope := range request.Scopes {
		if !scopepolicy.ScopeID(scope) || i > 0 && request.Scopes[i-1] == scope {
			return zero, domain.Invalid("invalid reverification scopes")
		}
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	tx := transaction.tx
	var root string
	var current int
	err = tx.QueryRowContext(ctx, "SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?", request.TimelineID).Scan(&root, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, temporalNotFound()
	}
	if err != nil {
		return zero, err
	}
	segments, err := temporalSegments(ctx, tx, request.TimelineID, current)
	if err != nil {
		return zero, err
	}
	decision, infos, _, err := s.temporalAuthority(ctx, tx, principal, selector, request.TimelineID, root, segments, "write")
	if err != nil {
		return zero, err
	}
	readDecision, _, _, err := s.temporalAuthority(ctx, tx, principal, selector, request.TimelineID, root, segments, "get")
	if err != nil {
		return zero, err
	}
	expires := decision.ExpiresAt
	if readDecision.ExpiresAt.Before(expires) {
		expires = readDecision.ExpiresAt
	}
	if current != request.Revision {
		return zero, domain.Fail("conflict", "temporal revision changed")
	}
	index := slices.IndexFunc(segments, func(s domain.TemporalSegment) bool { return s.ID == request.SegmentID })
	if index < 0 || segments[index].ReviewDue == nil {
		return zero, domain.Fail("conflict", "review deadline is unavailable")
	}
	segment, info := segments[index], infos[index]
	canonicalSelector := *selector
	canonicalSelector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	sort.Strings(canonicalSelector.RelatedScopes)
	fingerprint := temporalFingerprint(struct {
		Principal string
		Selector  scopepolicy.Selector
		Request   domain.TemporalReviewRequest
	}{principal, canonicalSelector, request})
	var job, oldFingerprint sql.NullString
	if err = tx.QueryRowContext(ctx, "SELECT job_id,dispatch_fingerprint FROM temporal_reviews WHERE timeline_id=? AND revision=? AND segment_id=?", request.TimelineID, current, segment.ID).Scan(&job, &oldFingerprint); err != nil {
		return zero, err
	}
	if job.Valid {
		if fingerprint != oldFingerprint.String {
			return zero, domain.Fail("conflict", "review dispatch has different input")
		}
		if _, err = transaction.arm(expires); err != nil {
			return zero, err
		}
		if err = transaction.close(); err != nil {
			return zero, transaction.contextError(err)
		}
		for _, issued := range []scopepolicy.Decision{decision, readDecision} {
			if err = (&authorizedAccess{store: s, decision: issued}).current(transaction.parent); err != nil {
				return zero, transaction.contextError(err)
			}
		}
		if err = transaction.check(); err != nil {
			return zero, err
		}
		return domain.TemporalReviewReceipt{JobID: job.String, State: "scheduled"}, nil
	}
	if info.Current != segment.Source.Version {
		return zero, domain.Fail("conflict", "Assertion version changed")
	}
	input, err := json.Marshal(struct {
		TimelineID string                   `json:"timeline_id"`
		Revision   int                      `json:"revision"`
		SegmentID  string                   `json:"segment_id"`
		Source     domain.TemporalReference `json:"source"`
		ReviewDue  time.Time                `json:"review_due"`
	}{request.TimelineID, current, segment.ID, segment.Source, *segment.ReviewDue})
	if err != nil {
		return zero, err
	}
	key := request.TimelineID + "/" + strconv.Itoa(current) + "/" + segment.ID
	queue := maintenance.Request{Selector: selector, Scopes: request.Scopes, Handler: request.Handler, HandlerVersion: request.Version, IdempotencyKey: key,
		Sources:         []maintenance.Source{{Kind: "temporal", ID: request.TimelineID, Revision: int64(current)}, {Kind: "assertion", ID: segment.Source.AssertionID, Revision: int64(segment.Source.Version)}, {Kind: "evidence", ID: root, Revision: 1}},
		DependencyToken: key, Input: input, Priority: 1}
	if info.EvidenceID != root {
		queue.Sources = append(queue.Sources, maintenance.Source{Kind: "evidence", ID: info.EvidenceID, Revision: 1})
	}
	now := time.Now().UTC()
	eligible := now
	if segment.ReviewDue.After(eligible) {
		eligible = *segment.ReviewDue
	}
	receipt, queueDecision, err := s.enqueueMaintenanceDecisionInTx(ctx, tx, principal, queue, registry, admit, now, eligible)
	if err != nil {
		return zero, err
	}
	if queueDecision.ExpiresAt.Before(expires) {
		expires = queueDecision.ExpiresAt
	}
	ctx, err = transaction.arm(expires)
	if err != nil {
		return zero, err
	}
	issuedDecisions := []scopepolicy.Decision{decision, readDecision, queueDecision}
	if err = admitAuthorization(ctx, admit, struct {
		Action      string                       `json:"action"`
		Request     domain.TemporalReviewRequest `json:"request"`
		Receipt     domain.TemporalReviewReceipt `json:"receipt"`
		Fingerprint string                       `json:"fingerprint"`
	}{"dispatch_temporal_review", request, domain.TemporalReviewReceipt{JobID: receipt.JobID, State: "scheduled"}, fingerprint}); err != nil {
		return zero, transaction.contextError(err)
	}
	for _, issued := range issuedDecisions {
		if err = (&authorizedAccess{store: s, decision: issued}).currentUsing(ctx, tx); err != nil {
			return zero, transaction.contextError(err)
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE temporal_reviews SET job_id=?,dispatch_fingerprint=? WHERE timeline_id=? AND revision=? AND segment_id=? AND job_id IS NULL", receipt.JobID, fingerprint, request.TimelineID, current, segment.ID); err != nil {
		return zero, transaction.contextError(err)
	}
	if temporalCommitSeam != nil {
		if err = temporalCommitSeam("review_before_commit"); err != nil {
			return zero, transaction.contextError(err)
		}
	}
	for _, issued := range issuedDecisions {
		if err = (&authorizedAccess{store: s, decision: issued}).currentUsing(ctx, tx); err != nil {
			return zero, transaction.contextError(err)
		}
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if temporalCommitSeam != nil {
		if err = temporalCommitSeam("review_after_commit"); err != nil {
			return zero, transaction.contextError(err)
		}
	}
	if err = transaction.close(); err != nil {
		return zero, transaction.contextError(err)
	}
	for _, issued := range issuedDecisions {
		if err = (&authorizedAccess{store: s, decision: issued}).current(transaction.parent); err != nil {
			return zero, transaction.contextError(err)
		}
	}
	if err = transaction.check(); err != nil {
		return zero, err
	}
	return domain.TemporalReviewReceipt{JobID: receipt.JobID, State: "scheduled"}, nil
}
