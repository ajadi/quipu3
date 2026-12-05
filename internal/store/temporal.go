package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Test-only seams share TASK-114's deterministic clock/fault support. They are
// never configured by request data and default to the trusted server clock.
var temporalClockSeam func() time.Time
var temporalCommitSeam func(string) error

func temporalNow() time.Time {
	if temporalClockSeam != nil {
		return temporalClockSeam().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func temporalNotFound() error { return domain.Fail("not_found", "temporal assertion is unavailable") }

type temporalSource struct {
	Ref                domain.TemporalReference
	EvidenceID, Scopes string
	Observed, Created  int64
	Current            int
}

func temporalLoadSource(ctx context.Context, tx *sql.Tx, ref domain.TemporalReference) (temporalSource, error) {
	return temporalLoadSourcePrepared(ctx, tx, nil, ref)
}

func temporalLoadSourcePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, ref domain.TemporalReference) (info temporalSource, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			info = temporalSource{}
			retErr = err
		}
	}()
	info = temporalSource{Ref: ref}
	var supporting, opposing string
	err := compositionQueryRow(ctx, tx, p, `SELECT v.evidence_id,e.memberships,e.observed_at,v.created_at,a.current_version,v.supporting_roots,v.opposing_roots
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

func temporalSegments(ctx context.Context, tx *sql.Tx, id string, revision int) ([]domain.TemporalSegment, error) {
	return temporalSegmentsPrepared(ctx, tx, nil, id, revision)
}

func temporalSegmentsPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, id string, revision int) (segments []domain.TemporalSegment, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			segments = nil
			retErr = err
		}
	}()
	rows, err := compositionQueryRows(ctx, tx, p, `SELECT segment_id,assertion_id,assertion_version,valid_from,valid_until,review_due FROM temporal_segments WHERE timeline_id=? AND revision=? ORDER BY ordinal LIMIT 65`, id, revision)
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

func temporalOptional(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMicro(v.Int64).UTC()
	return &t
}

// temporalAuthority checks the immutable root, every exact source Evidence and
// Assertion identity together, retaining all contributing restrictions. Frame
// metadata and content are published only under this same decision fence.
func (s *Store) temporalAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, id, rootEvidence string, segments []domain.TemporalSegment, operation string) (scopepolicy.Decision, []temporalSource, []string, error) {
	return s.temporalAuthorityPrepared(ctx, tx, nil, principal, selector, id, rootEvidence, segments, operation)
}

func (s *Store) temporalAuthorityPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, principal string, selector *scopepolicy.Selector, id, rootEvidence string, segments []domain.TemporalSegment, operation string) (result scopepolicy.Decision, sources []temporalSource, scopes []string, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			result, sources, scopes = scopepolicy.Decision{}, nil, nil
			retErr = err
		}
	}()
	var zero scopepolicy.Decision
	snapshot, err := s.provenanceBaseSnapshotPrepared(ctx, tx, p)
	if err != nil {
		return zero, nil, nil, err
	}
	return s.temporalAuthorityAt(ctx, tx, p, principal, selector, id, rootEvidence, segments, operation, snapshot, time.Now().UTC())
}

// Preserve composition's original issue time and authority; add only the exact
// participant objects to a private map before resolving the complete action.
func (s *Store) temporalAuthorityAt(ctx context.Context, tx *sql.Tx, p *compositionPreparation, principal string, selector *scopepolicy.Selector, id, rootEvidence string, segments []domain.TemporalSegment, operation string, snapshot scopepolicy.Snapshot, issued time.Time) (scopepolicy.Decision, []temporalSource, []string, error) {
	var zero scopepolicy.Decision
	snapshot.Objects = maps.Clone(snapshot.Objects)
	objects := map[string][]string{}
	allScopes := []string{}
	add := func(objectID, raw string) error {
		object, err := provenanceObject(objectID, raw)
		if err != nil {
			return err
		}
		objects[objectID] = append(objects[objectID], object.Guard.Restrictions...)
		allScopes = append(allScopes, object.Guard.Restrictions...)
		return nil
	}
	var rootScopes string
	err := compositionQueryRow(ctx, tx, p, "SELECT memberships FROM evidence_records WHERE evidence_id=?", rootEvidence).Scan(&rootScopes)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, nil, nil, temporalNotFound()
	}
	if err != nil {
		return zero, nil, nil, err
	}
	if err = add(rootEvidence, rootScopes); err != nil {
		return zero, nil, nil, err
	}
	if err = add(id, rootScopes); err != nil {
		return zero, nil, nil, err
	}
	infos := []temporalSource{}
	for _, segment := range segments {
		info, err := temporalLoadSourcePrepared(ctx, tx, p, segment.Source)
		if err != nil {
			return zero, nil, nil, err
		}
		infos = append(infos, info)
		if err = add(info.EvidenceID, info.Scopes); err != nil {
			return zero, nil, nil, err
		}
		if err = add(info.Ref.AssertionID, info.Scopes); err != nil {
			return zero, nil, nil, err
		}
	}
	for objectID, scopes := range objects {
		sort.Strings(scopes)
		scopes = slices.Compact(scopes)
		raw, _ := json.Marshal(scopes)
		object, err := provenanceObject(objectID, string(raw))
		if err != nil {
			return zero, nil, nil, err
		}
		snapshot.Objects[objectID] = object
	}
	decision, err := snapshot.Resolve(principal, selector, operation, issued)
	if err != nil {
		return zero, nil, nil, temporalNotFound()
	}
	if err = p.register(compositionTemporal, decision); err != nil {
		return zero, nil, nil, err
	}
	for objectID := range objects {
		permission, allowed := decision.Permissions[objectID]
		if !allowed || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 || snapshot.AbsoluteDenied(decision, objectID) {
			return zero, nil, nil, temporalNotFound()
		}
	}
	sort.Strings(allScopes)
	allScopes = slices.Compact(allScopes)
	for _, scope := range allScopes {
		if _, allowed := decision.Grants[scope]; !allowed {
			return zero, nil, nil, temporalNotFound()
		}
	}
	return decision, infos, allScopes, nil
}

func temporalFingerprint(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// temporalMetadataContext keeps metadata work within the original root lease.
// Complete participant authority still arms the write transaction exactly once.
func (s *Store) temporalMetadataContext(ctx context.Context, tx *sql.Tx, decision scopepolicy.Decision) (context.Context, context.CancelFunc, func(error) error, error) {
	access := &authorizedAccess{store: s, decision: decision}
	check := func(err error) error {
		if authorityErr := access.currentUsing(ctx, tx); authorityErr != nil {
			return authorityErr
		}
		return err
	}
	if err := check(nil); err != nil {
		return nil, nil, nil, err
	}
	deadline := decision.ExpiresAt
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	work, cancel := context.WithDeadline(ctx, deadline)
	return work, cancel, check, nil
}

func (s *Store) ReviseTemporal(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.TemporalRevision, admit scopepolicy.Admission) (domain.TemporalReceipt, error) {
	var zero domain.TemporalReceipt
	request, err := domain.NormalizeTemporalRevision(request)
	if err != nil {
		return zero, err
	}
	if !scopepolicy.Text(principal) || len(principal) > 256 || selector == nil || admit == nil {
		return zero, domain.Invalid("temporal actor, selector and admission are required")
	}
	canonicalSelector := *selector
	canonicalSelector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	sort.Strings(canonicalSelector.RelatedScopes)
	fingerprint := temporalFingerprint(struct {
		Principal string
		Selector  scopepolicy.Selector
		Request   domain.TemporalRevision
	}{principal, canonicalSelector, request})
	s.authority.Lock()
	defer s.authority.Unlock()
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
		// Even a first revision resolves its trusted root before CAS/existence disclosure.
		info, loadErr := temporalLoadSource(ctx, tx, domain.TemporalReference{AssertionID: request.TimelineID, Version: 1})
		if loadErr != nil {
			return zero, loadErr
		}
		root, current, err = info.EvidenceID, 0, nil
	}
	if err != nil {
		return zero, err
	}
	rootDecision, _, _, err := s.temporalAuthority(ctx, tx, principal, selector, request.TimelineID, root, nil, "write")
	if err != nil {
		return zero, err
	}
	metadataCtx, cancelMetadata, checkMetadata, err := s.temporalMetadataContext(ctx, tx, rootDecision)
	if err != nil {
		return zero, err
	}
	defer cancelMetadata()
	var oldFingerprint, oldPrincipal string
	var oldRevision int
	var oldRecorded int64
	err = tx.QueryRowContext(metadataCtx, "SELECT revision,recorded_at,fingerprint,principal FROM temporal_frames WHERE timeline_id=? AND command_id=?", request.TimelineID, request.CommandID).Scan(&oldRevision, &oldRecorded, &oldFingerprint, &oldPrincipal)
	if fenceErr := checkMetadata(nil); fenceErr != nil {
		return zero, fenceErr
	}
	if err == nil {
		_, managed, metadataErr := compositionVerifyFrameMetadata(metadataCtx, tx, compositionFrameKey{timelineID: request.TimelineID, revision: oldRevision})
		if metadataErr = checkMetadata(metadataErr); metadataErr != nil {
			return zero, metadataErr
		}
		if managed {
			return zero, checkMetadata(domain.Fail("policy_unavailable", "composition frame requires its joint command"))
		}
		segments, err := temporalSegments(metadataCtx, tx, request.TimelineID, oldRevision)
		if err != nil {
			return zero, checkMetadata(err)
		}
		decision, _, _, err := s.temporalAuthority(metadataCtx, tx, principal, selector, request.TimelineID, root, segments, "write")
		if err = checkMetadata(err); err != nil {
			return zero, err
		}
		if rootDecision.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = rootDecision.ExpiresAt
		}
		ctx, err = transaction.arm(decision.ExpiresAt)
		if err != nil {
			return zero, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			var cancelWork context.CancelFunc
			ctx, cancelWork = context.WithDeadline(ctx, deadline)
			defer cancelWork()
		}
		if oldPrincipal != principal || oldFingerprint != fingerprint {
			return zero, domain.Fail("conflict", "temporal command has different input")
		}
		if err = transaction.close(); err != nil {
			return zero, err
		}
		if err = (&authorizedAccess{store: s, decision: rootDecision}).current(transaction.parent); err != nil {
			return zero, transaction.contextError(err)
		}
		if err = (&authorizedAccess{store: s, decision: decision}).current(transaction.parent); err != nil {
			return zero, transaction.contextError(err)
		}
		if err = transaction.check(); err != nil {
			return zero, err
		}
		return domain.TemporalReceipt{TimelineID: request.TimelineID, Revision: oldRevision, RecordedAt: time.UnixMicro(oldRecorded).UTC()}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	_, managed, metadataErr := compositionVerifyTemporalCommandMetadata(metadataCtx, tx, request.TimelineID, request.CommandID)
	if err = checkMetadata(metadataErr); err != nil {
		return zero, err
	}
	if managed {
		return zero, domain.Fail("policy_unavailable", "composition frame requires its joint command")
	}
	prior := []domain.TemporalSegment{}
	if current > 0 {
		prior, err = temporalSegments(metadataCtx, tx, request.TimelineID, current)
		if err != nil {
			return zero, checkMetadata(err)
		}
	}
	// Include the proposed source before disclosing the current revision or target.
	authorize := append(slices.Clone(prior), domain.TemporalSegment{Source: request.Source})
	decision, infos, _, err := s.temporalAuthority(metadataCtx, tx, principal, selector, request.TimelineID, root, authorize, "write")
	if err = checkMetadata(err); err != nil {
		return zero, err
	}
	if rootDecision.ExpiresAt.Before(decision.ExpiresAt) {
		decision.ExpiresAt = rootDecision.ExpiresAt
	}
	ctx, err = transaction.arm(decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		var cancelWork context.CancelFunc
		ctx, cancelWork = context.WithDeadline(ctx, deadline)
		defer cancelWork()
	}
	if request.ExpectedRevision != current {
		return zero, domain.Fail("conflict", "temporal revision changed")
	}
	if infos[len(infos)-1].Current != request.Source.Version {
		return zero, domain.Fail("conflict", "Assertion version changed")
	}
	segments, err := prepareTemporalSegments(prior, request, infos)
	if err != nil {
		return zero, err
	}
	receipt, err := prepareTemporalReceipt(ctx, tx, request, current, infos, temporalNow())
	if err != nil {
		return zero, err
	}
	if err = (&authorizedAccess{store: s, decision: rootDecision}).currentUsing(transaction.parent, tx); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = admitTemporalResult(ctx, admit, principal, fingerprint, root, request, receipt, segments); err != nil {
		return zero, err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if err = persistTemporalResult(ctx, tx, principal, fingerprint, root, request, current, receipt, segments); err != nil {
		return zero, err
	}
	if temporalCommitSeam != nil {
		if err = temporalCommitSeam("revision_before_commit"); err != nil {
			return zero, err
		}
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if temporalCommitSeam != nil {
		if err = temporalCommitSeam("revision_after_commit"); err != nil {
			return zero, err
		}
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = (&authorizedAccess{store: s, decision: rootDecision}).current(transaction.parent); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = (&authorizedAccess{store: s, decision: decision}).current(transaction.parent); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = transaction.check(); err != nil {
		return zero, err
	}
	return receipt, nil
}

func (s *Store) DeliverTemporal(ctx context.Context, principal string, selector *scopepolicy.Selector, query domain.TemporalQuery, sink func([]byte) error) (retErr error) {
	query, err := domain.NormalizeTemporalQuery(query)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("a temporal publication sink is required")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var root string
	if err = tx.QueryRowContext(ctx, "SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?", query.TimelineID).Scan(&root); errors.Is(err, sql.ErrNoRows) {
		return temporalNotFound()
	}
	if err != nil {
		return err
	}
	decision, _, _, err := s.temporalAuthority(ctx, tx, principal, selector, query.TimelineID, root, nil, "get")
	if err != nil {
		return err
	}
	metadataCtx, cancelMetadata, checkMetadata, err := s.temporalMetadataContext(ctx, tx, decision)
	if err != nil {
		return err
	}
	defer cancelMetadata()
	parentCtx := ctx
	rootDecision := decision
	finished := false
	defer func() {
		access := &authorizedAccess{store: s, decision: rootDecision}
		var fenceErr error
		if finished {
			fenceErr = access.current(parentCtx)
		} else {
			fenceErr = access.currentUsing(parentCtx, tx)
		}
		if fenceErr == nil {
			complete := &authorizedAccess{store: s, decision: decision}
			if finished {
				fenceErr = complete.current(parentCtx)
			} else {
				fenceErr = complete.currentUsing(parentCtx, tx)
			}
		}
		if fenceErr != nil {
			retErr = fenceErr
		}
	}()
	ctx = metadataCtx
	view := domain.TemporalView{TimelineID: query.TimelineID, ValidAt: query.ValidAt, RecordedCutoff: query.RecordedAt, Applicability: "unknown", Freshness: "unknown", BasisState: "unavailable"}
	var revision int
	var recorded int64
	err = tx.QueryRowContext(metadataCtx, `SELECT revision,recorded_at,change_kind,arrival FROM temporal_frames WHERE timeline_id=? AND recorded_at<=? ORDER BY recorded_at DESC,revision DESC LIMIT 1`, query.TimelineID, query.RecordedAt.UnixMicro()).Scan(&revision, &recorded, &view.Kind, &view.Arrival)
	if fenceErr := checkMetadata(nil); fenceErr != nil {
		return fenceErr
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return checkMetadata(err)
	}
	if err == nil {
		if _, _, err = compositionVerifyFrameMetadata(metadataCtx, tx, compositionFrameKey{timelineID: query.TimelineID, revision: revision}); err != nil {
			return checkMetadata(err)
		}
		if err = checkMetadata(nil); err != nil {
			return err
		}
		segments, err := temporalSegments(metadataCtx, tx, query.TimelineID, revision)
		if err != nil {
			return checkMetadata(err)
		}
		candidate, infos, _, authorityErr := s.temporalAuthority(metadataCtx, tx, principal, selector, query.TimelineID, root, segments, "get")
		if authorityErr != nil {
			return checkMetadata(authorityErr)
		}
		if err = checkMetadata(nil); err != nil {
			return err
		}
		// Retain the issued root decision on refusal. A complete decision becomes
		// current only after successful resolution and the original-root fence.
		decision = candidate
		hydrationDeadline := decision.ExpiresAt
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(hydrationDeadline) {
			hydrationDeadline = deadline
		}
		var cancelHydration context.CancelFunc
		ctx, cancelHydration = context.WithDeadline(ctx, hydrationDeadline)
		defer cancelHydration()
		for _, info := range infos {
			if info.Observed > query.RecordedAt.UnixMicro() || info.Created > query.RecordedAt.UnixMicro() {
				return temporalNotFound()
			}
		}
		at := time.UnixMicro(recorded).UTC()
		view.Revision, view.RecordedAt = revision, &at
		view.Applicability, view.BasisState = "outside_interval", "current"
		index := -1
		for i, segment := range segments {
			if domain.ContainsTemporal(segment, query.ValidAt) {
				index = i
				view.Applicability = "applicable"
				break
			}
			if segment.ValidFrom == nil && segment.ValidUntil == nil {
				index = i
				view.Applicability = "unknown"
			}
		}
		if index >= 0 {
			segment, info := segments[index], infos[index]
			view.Segment, view.EvidenceID = &segment, info.EvidenceID
			observed := time.UnixMicro(info.Observed).UTC()
			view.ObservedAt = &observed
			if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
				return err
			}
			if err = tx.QueryRowContext(ctx, "SELECT status,interpretation FROM assertion_versions WHERE assertion_id=? AND version=?", segment.Source.AssertionID, segment.Source.Version).Scan(&view.Status, &view.Interpretation); err != nil {
				return err
			}
			if err = checkMetadata(nil); err != nil {
				return err
			}
			var latest int
			if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(v.version),0) FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id=? AND v.created_at<=? AND e.observed_at<=?`, segment.Source.AssertionID, query.RecordedAt.UnixMicro(), query.RecordedAt.UnixMicro()).Scan(&latest); err != nil {
				return err
			}
			if latest != segment.Source.Version {
				view.BasisState, view.Freshness = "revised", "stale"
			}
			if segment.ReviewDue != nil {
				if !query.RecordedAt.Before(*segment.ReviewDue) {
					view.Freshness = "stale"
				} else if view.Freshness != "stale" {
					view.Freshness = "current"
				}
			}
		}
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return err
	}
	payload, err := json.Marshal(view)
	if err != nil {
		return err
	}
	if len(payload) > domain.MaxContentBytes {
		return domain.Fail("not_available", "temporal result exceeds publication bound")
	}
	finished = true
	if err = tx.Commit(); err != nil {
		return err
	}
	if err = (&authorizedAccess{store: s, decision: rootDecision}).current(parentCtx); err != nil {
		return err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).current(parentCtx); err != nil {
		return err
	}
	return sink(payload)
}

// prepareTemporalSegments applies only the ordinary pure segment/review rules.
// Authority, admission, SQL persistence and physical commit stay with the caller.
func prepareTemporalSegments(prior []domain.TemporalSegment, request domain.TemporalRevision, infos []temporalSource) ([]domain.TemporalSegment, error) {
	if request.Kind == "correction" || request.Kind == "world_change" {
		for i, segment := range prior {
			if segment.ID == request.TargetSegmentID && segment.ReviewDue != nil &&
				(request.ReviewDue == nil || request.ReviewDue.After(*segment.ReviewDue)) &&
				infos[i].EvidenceID == infos[len(infos)-1].EvidenceID {
				return nil, domain.Fail("policy_rejected", "extending a review deadline requires new Evidence")
			}
		}
	}
	segments, err := domain.ApplyTemporalRevision(prior, request)
	if err != nil {
		return nil, err
	}
	return segments, nil
}

func prepareTemporalReceipt(ctx context.Context, tx *sql.Tx, request domain.TemporalRevision, current int, infos []temporalSource, now time.Time) (domain.TemporalReceipt, error) {
	return prepareTemporalReceiptPrepared(ctx, tx, nil, request, current, infos, now)
}

func prepareTemporalReceiptPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, request domain.TemporalRevision, current int, infos []temporalSource, now time.Time) (receipt domain.TemporalReceipt, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			receipt, retErr = domain.TemporalReceipt{}, err
		}
	}()
	if err := p.checkUnarmed(); err != nil {
		return domain.TemporalReceipt{}, err
	}
	if now.Year() < 1 || now.Year() > 9999 {
		return domain.TemporalReceipt{}, domain.Fail("unavailable", "recorded clock is unavailable")
	}
	if current > 0 {
		var last int64
		if err := compositionQueryRow(ctx, tx, p, "SELECT recorded_at FROM temporal_frames WHERE timeline_id=? AND revision=?", request.TimelineID, current).Scan(&last); err != nil {
			return domain.TemporalReceipt{}, err
		}
		// Reject a backwards clock rather than manufacture a future timestamp.
		// Equal timestamps are ordered deterministically by frame revision.
		if now.UnixMicro() < last {
			return domain.TemporalReceipt{}, domain.Fail("unavailable", "recorded clock moved backwards")
		}
	}
	for _, info := range infos {
		if info.Observed > now.UnixMicro() || info.Created > now.UnixMicro() {
			return domain.TemporalReceipt{}, domain.Fail("unavailable", "source is ahead of recorded clock")
		}
	}
	receipt = domain.TemporalReceipt{TimelineID: request.TimelineID, Revision: current + 1, RecordedAt: now}
	return receipt, nil
}

func admitTemporalResult(ctx context.Context, admit scopepolicy.Admission, principal, fingerprint, root string, request domain.TemporalRevision, receipt domain.TemporalReceipt, segments []domain.TemporalSegment) error {
	candidate := struct {
		Receipt      domain.TemporalReceipt   `json:"receipt"`
		Principal    string                   `json:"principal"`
		Fingerprint  string                   `json:"fingerprint"`
		RootEvidence string                   `json:"root_evidence_id"`
		Request      domain.TemporalRevision  `json:"request"`
		Segments     []domain.TemporalSegment `json:"segments"`
	}{receipt, principal, fingerprint, root, request, segments}
	if err := admitAuthorization(ctx, admit, candidate); err != nil {
		return err
	}
	return nil
}

func persistTemporalResult(ctx context.Context, tx *sql.Tx, principal, fingerprint, root string, request domain.TemporalRevision, current int, receipt domain.TemporalReceipt, segments []domain.TemporalSegment) error {
	return persistTemporalResultMarked(ctx, tx, principal, fingerprint, root, request, current, receipt, segments, nil)
}

// A marked child must be born in the joint caller's already admitted, armed
// transaction. This private seam does not supply the caller's SQL fences.
func persistTemporalResultMarked(ctx context.Context, tx *sql.Tx, principal, fingerprint, root string, request domain.TemporalRevision, current int, receipt domain.TemporalReceipt, segments []domain.TemporalSegment, compositionBinding *string) error {
	return persistTemporalResultArmed(ctx, tx, principal, fingerprint, root, request, current, receipt, segments, compositionBinding, nil)
}

func persistTemporalResultArmed(ctx context.Context, tx *sql.Tx, principal, fingerprint, root string, request domain.TemporalRevision, current int, receipt domain.TemporalReceipt, segments []domain.TemporalSegment, compositionBinding *string, owner *compositionPersistence) error {
	bindingID := ""
	if compositionBinding != nil {
		bindingID = *compositionBinding
		if err := domain.ValidateID(bindingID); err != nil {
			return err
		}
	}
	if current == 0 {
		var count int
		if err := compositionPersistenceQueryRow(ctx, tx, owner, "SELECT count(*) FROM temporal_assertions").Scan(&count); err != nil {
			return err
		}
		if count >= 10000 {
			return domain.Fail("quota_exceeded", "temporal timeline quota reached")
		}
		if _, err := compositionExec(ctx, tx, owner, 0, false, "INSERT INTO temporal_assertions(timeline_id,root_evidence_id,current_revision) VALUES(?,?,?)", request.TimelineID, root, receipt.Revision); err != nil {
			return err
		}
	} else {
		result, err := compositionExec(ctx, tx, owner, 0, true, "UPDATE temporal_assertions SET current_revision=? WHERE timeline_id=? AND current_revision=?", receipt.Revision, request.TimelineID, current)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return domain.Fail("conflict", "temporal revision changed")
		}
	}
	var target any
	if request.TargetSegmentID != "" {
		target = request.TargetSegmentID
	}
	if compositionBinding == nil {
		if _, err := compositionExec(ctx, tx, owner, 0, false, `INSERT INTO temporal_frames(timeline_id,revision,command_id,principal,fingerprint,change_kind,arrival,target_segment_id,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)`, request.TimelineID, receipt.Revision, request.CommandID, principal, fingerprint, request.Kind, request.Arrival, target, receipt.RecordedAt.UnixMicro()); err != nil {
			return err
		}
	} else {
		if _, err := compositionExec(ctx, tx, owner, 0, false, `INSERT INTO temporal_frames(timeline_id,revision,command_id,principal,fingerprint,change_kind,arrival,target_segment_id,recorded_at,composition_binding_id) VALUES(?,?,?,?,?,?,?,?,?,?)`, request.TimelineID, receipt.Revision, request.CommandID, principal, fingerprint, request.Kind, request.Arrival, target, receipt.RecordedAt.UnixMicro(), bindingID); err != nil {
			return err
		}
	}
	for i, segment := range segments {
		if _, err := compositionExec(ctx, tx, owner, 0, false, `INSERT INTO temporal_segments(timeline_id,revision,segment_id,ordinal,assertion_id,assertion_version,valid_from,valid_until,review_due) VALUES(?,?,?,?,?,?,?,?,?)`, request.TimelineID, receipt.Revision, segment.ID, i, segment.Source.AssertionID, segment.Source.Version, micros(segment.ValidFrom), micros(segment.ValidUntil), micros(segment.ReviewDue)); err != nil {
			return err
		}
		if segment.ReviewDue != nil {
			if _, err := compositionExec(ctx, tx, owner, 0, false, "INSERT INTO temporal_reviews(timeline_id,revision,segment_id,due_at) VALUES(?,?,?,?)", request.TimelineID, receipt.Revision, segment.ID, segment.ReviewDue.UnixMicro()); err != nil {
				return err
			}
		}
	}
	return nil
}
