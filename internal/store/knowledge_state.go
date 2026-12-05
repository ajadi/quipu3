package store

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverKnowledgeState is an opt-in extension of the original search boundary.
// It does not invoke public readers, release their transaction or renew a lease.
func (s *Store) DeliverKnowledgeState(ctx context.Context, principal string, selector *scopepolicy.Selector, query scopepolicy.Query, plan domain.SearchPlan, request domain.KnowledgeStateRequest, sink func(context.Context, []byte) error) error {
	request, err := domain.NormalizeKnowledgeStateRequest(request)
	if err != nil {
		return err
	}
	return s.deliverSearchPlan(ctx, principal, selector, query, plan, &request, nil, sink)
}

type knowledgeStateAdmissionKey struct{}

var errKnowledgeStateEdges = errors.New("KnowledgeState edge budget")
var errKnowledgeStateUnavailable = errors.New("KnowledgeState observation unavailable")

type knowledgeStatePreparation struct {
	store       *Store
	transaction *leaseTransaction
	snapshot    scopepolicy.Snapshot
	issued      time.Time
	expires     time.Time
	principal   string
	selector    *scopepolicy.Selector
	decisions   []*authorizedAccess
	allowance   domain.SearchBudgets
	consumed    domain.SearchBudgets
	metadata    []knowledgeMetadata
}

func (p *knowledgeStatePreparation) retain(access knowledgeAccess) {
	p.decisions = append(p.decisions, access.decisions...)
	if access.expires.Before(p.expires) {
		p.expires = access.expires
	}
}

func (p *knowledgeStatePreparation) current(ctx context.Context) error {
	if err := p.transaction.check(); err != nil {
		return err
	}
	for _, access := range p.decisions {
		if err := access.currentUsing(ctx, p.transaction.tx); err != nil {
			return err
		}
	}
	for _, metadata := range p.metadata {
		if err := knowledgeRecheckHeads(ctx, p.transaction.tx, metadata); err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}

func stateUnavailable(err error) bool {
	var failure *domain.Error
	return errors.As(err, &failure) && failure.Code == "not_found"
}

func stateIntegrity() error {
	return domain.Fail("storage_error", "KnowledgeState metadata is invalid")
}

func (p *knowledgeStatePreparation) compose(ctx context.Context, result *scopepolicy.Result, request domain.KnowledgeStateRequest) error {
	ctx = context.WithValue(ctx, knowledgeStateAdmissionKey{}, p.admitKnowledge)
	unknown, _ := domain.ProjectKnowledgeState(domain.KnowledgeStateObservation{})
	report := &domain.KnowledgeStateReport{Schema: request.Schema, Subjects: make([]domain.KnowledgeStateAssessment, len(request.Subjects))}
	result.KnowledgeState = report
	for i, subject := range request.Subjects {
		report.Subjects[i] = domain.KnowledgeStateAssessment{Ordinal: i, Kind: subject.Kind, State: unknown}
	}
	// Atom publication does not prove semantic support, acceptance or freshness.
	// Only the executed, admitted graph may add a conflict observation later.
	for i := range result.Records {
		state, _ := domain.ProjectKnowledgeState(domain.KnowledgeStateObservation{Evidence: "available", Applicability: "applicable"})
		result.Records[i].KnowledgeState = &state
	}
	if result.SearchPlan.State != "complete" {
		return nil
	}
	// Partition by public request position, never by discovered or hidden size.
	// Used charges reserved participant units; unused quotas are not recycled.
	remainingCandidates := result.SearchPlan.Budgets.Candidates - result.SearchPlan.Used.Candidates
	remainingEdges := result.SearchPlan.Budgets.Edges - result.SearchPlan.Used.Edges
	if len(request.Subjects) > 0 {
		result.SearchPlan.Used.Candidates += remainingCandidates
		result.SearchPlan.Used.Edges += remainingEdges
	}
	for i, subject := range request.Subjects {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.allowance = domain.SearchBudgets{Candidates: statePartition(remainingCandidates, len(request.Subjects), i), Edges: statePartition(remainingEdges, len(request.Subjects), i)}
		p.consumed = domain.SearchBudgets{}
		var observation domain.KnowledgeStateObservation
		var candidates, edges int
		var err error
		if subject.Kind == "knowledge" {
			observation, candidates, edges, err = p.knowledge(ctx, *subject.Knowledge)
		} else {
			observation, candidates, edges, err = p.temporal(ctx, *subject.Temporal)
		}
		if err != nil {
			if errors.Is(err, errSearchCandidateBudget) || errors.Is(err, errKnowledgeStateEdges) || errors.Is(err, errKnowledgeStateUnavailable) {
				continue // Admission refuses without exposing protected proof size/authority.
			}
			if stateUnavailable(err) {
				continue // Missing and completely restricted observations are identical.
			}
			return err
		}
		_, _ = candidates, edges // Admission charges work before proof execution.
		state, err := domain.ProjectKnowledgeState(observation)
		if err != nil {
			return err
		}
		report.Subjects[i].State = state
	}
	return nil
}

func (p *knowledgeStatePreparation) knowledge(ctx context.Context, query domain.KnowledgeQuery) (domain.KnowledgeStateObservation, int, int, error) {
	var zero domain.KnowledgeStateObservation
	if err := erasureIdentityAvailable(ctx, p.transaction.tx, "knowledge", query.KnowledgeID); err != nil {
		return zero, 0, 0, err
	}
	if err := p.guardKnowledge(ctx, query.KnowledgeID, query.Revision); err != nil {
		return zero, 0, 0, err
	}
	// Distinguish an absent requested revision from a broken retained proof. The
	// latter must abort instead of publishing a convenient unknown assessment.
	var head int
	err := p.transaction.tx.QueryRowContext(ctx, "SELECT h.revision FROM knowledge_records r LEFT JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id WHERE r.knowledge_id=?", query.KnowledgeID).Scan(&head)
	if errors.Is(err, sql.ErrNoRows) || err == nil && query.Revision > head {
		return zero, 0, 0, knowledgeNotFound()
	}
	if err != nil {
		return zero, 0, 0, err
	}
	m, err := loadKnowledgeMetadata(ctx, p.transaction.tx, query.KnowledgeID, query.Revision)
	if err != nil {
		if stateUnavailable(err) {
			err = stateIntegrity()
		}
		return zero, 0, 0, err
	}
	access, err := p.store.knowledgeAuthorityAt(ctx, p.transaction.tx, p.principal, p.selector, m, "get", query.Revision != 0, p.snapshot, p.issued)
	if err != nil {
		return zero, 0, 0, err
	}
	p.retain(access)
	if err = access.current(ctx, p.transaction.tx, p.transaction); err != nil {
		return zero, 0, 0, err
	}
	if err = knowledgeRecheckHeads(ctx, p.transaction.tx, m); err != nil {
		return zero, 0, 0, stateIntegrity()
	}
	p.metadata = append(p.metadata, m)
	o := domain.KnowledgeStateObservation{Evidence: "available", Acceptance: m.status, Support: "unsupported"}
	unknownRole, substantive := false, false
	for _, source := range m.sources {
		substantive = substantive || source.ref.Role == "substantive"
		unknownRole = unknownRole || source.ref.Role == "unknown"
	}
	for _, parent := range m.parents {
		substantive = substantive || parent.Role == "substantive"
		unknownRole = unknownRole || parent.Role == "unknown"
	}
	if knowledgeWithdrawnSupport(m) {
		o.Support = "unsupported"
	} else if substantive {
		o.Support = "supported"
	} else if unknownRole {
		o.Support = "unknown"
	}
	if query.Revision == 0 {
		o.Freshness = "current"
		if !knowledgeSourcesCurrent(m) {
			o.Freshness = "stale"
		}
	}
	return o, 0, 0, nil
}

func (p *knowledgeStatePreparation) temporal(ctx context.Context, query domain.TemporalQuery) (domain.KnowledgeStateObservation, int, int, error) {
	var zero domain.KnowledgeStateObservation
	tx := p.transaction.tx
	if err := erasureIdentityAvailable(ctx, tx, "assertion", query.TimelineID); err != nil {
		return zero, 0, 0, err
	}
	if err := p.reserve(1, 0); err != nil {
		return zero, 0, 0, err
	}
	var root string
	err := tx.QueryRowContext(ctx, "SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?", query.TimelineID).Scan(&root)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, 0, 0, temporalNotFound()
	}
	if err != nil {
		return zero, 0, 0, err
	}
	if err = erasureIdentityAvailable(ctx, tx, "evidence", root); err != nil {
		return zero, 0, 0, err
	}
	resolve := func(segments []domain.TemporalSegment) ([]temporalSource, error) {
		decision, infos, _, err := p.store.temporalAuthorityAt(ctx, tx, nil, p.principal, p.selector, query.TimelineID, root, segments, "get", p.snapshot, p.issued)
		if err != nil {
			return nil, err
		}
		access := &authorizedAccess{store: p.store, decision: decision}
		p.retain(knowledgeAccess{decisions: []*authorizedAccess{access}, expires: decision.ExpiresAt})
		return infos, access.currentUsing(ctx, tx)
	}
	if _, err = resolve(nil); err != nil {
		return zero, 0, 0, err
	}
	var revision int
	err = tx.QueryRowContext(ctx, "SELECT revision FROM temporal_frames WHERE timeline_id=? AND recorded_at<=? ORDER BY recorded_at DESC,revision DESC LIMIT 1", query.TimelineID, query.RecordedAt.UnixMicro()).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, 1, 0, nil
	}
	if err != nil {
		return zero, 0, 0, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM temporal_segments WHERE timeline_id=? AND revision=?", query.TimelineID, revision).Scan(&count); err != nil {
		return zero, 0, 0, err
	}
	if count > domain.MaxTemporalSegments {
		return zero, 0, 0, stateIntegrity()
	}
	if err = p.reserve(1+3*count, count); err != nil {
		return zero, 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT assertion_id,assertion_version FROM temporal_segments WHERE timeline_id=? AND revision=? LIMIT 65", query.TimelineID, revision)
	if err != nil {
		return zero, 0, 0, err
	}
	var refs []domain.KnowledgeSource
	for rows.Next() {
		var ref domain.KnowledgeSource
		if err = rows.Scan(&ref.AssertionID, &ref.Version); err != nil {
			rows.Close()
			return zero, 0, 0, err
		}
		refs = append(refs, ref)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, 0, 0, err
	}
	for _, ref := range refs {
		if err = p.guardSource(ctx, ref, false); err != nil {
			return zero, 0, 0, err
		}
	}
	if _, _, err = compositionVerifyFrameMetadata(ctx, tx, compositionFrameKey{timelineID: query.TimelineID, revision: revision}); err != nil {
		return zero, 0, 0, err
	}
	segments, err := temporalSegments(ctx, tx, query.TimelineID, revision)
	if err != nil {
		return zero, 0, 0, err
	}
	infos, err := resolve(segments)
	if err != nil {
		return zero, 0, 0, err
	}
	proof := knowledgeMetadata{}
	for _, info := range infos {
		if info.Observed > query.RecordedAt.UnixMicro() || info.Created > query.RecordedAt.UnixMicro() {
			return zero, 0, 0, temporalNotFound()
		}
		if err = erasureIdentityAvailable(ctx, tx, "assertion", info.Ref.AssertionID); err != nil {
			return zero, 0, 0, err
		}
		if err = erasureIdentityAvailable(ctx, tx, "evidence", info.EvidenceID); err != nil {
			return zero, 0, 0, err
		}
		source := knowledgeSource{ref: domain.KnowledgeSource{AssertionID: info.Ref.AssertionID, Version: info.Ref.Version, Role: "substantive"}, evidence: info.EvidenceID, current: info.Current}
		if err = sourceLifecycleMetadata(ctx, tx, &source); err != nil {
			return zero, 0, 0, err
		}
		proof.sources = append(proof.sources, source)
	}
	if err = knowledgeRecheckHeads(ctx, tx, proof); err != nil {
		return zero, 0, 0, stateIntegrity()
	}
	p.metadata = append(p.metadata, proof)
	o := domain.KnowledgeStateObservation{Applicability: "outside_interval"}
	index := -1
	for i, segment := range segments {
		if domain.ContainsTemporal(segment, query.ValidAt) {
			index, o.Applicability = i, "applicable"
			break
		}
		if segment.ValidFrom == nil && segment.ValidUntil == nil {
			index, o.Applicability = i, "unknown"
		}
	}
	if index >= 0 {
		segment := segments[index]
		o.Evidence, o.Support = "available", "supported"
		if err = tx.QueryRowContext(ctx, "SELECT status FROM assertion_versions WHERE assertion_id=? AND version=?", segment.Source.AssertionID, segment.Source.Version).Scan(&o.Acceptance); err != nil {
			return zero, 0, 0, err
		}
		var latest int
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(v.version),0) FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id=? AND v.created_at<=? AND e.observed_at<=?`, segment.Source.AssertionID, query.RecordedAt.UnixMicro(), query.RecordedAt.UnixMicro()).Scan(&latest); err != nil {
			return zero, 0, 0, err
		}
		retraction, err := sourceLifecycleRead(ctx, tx, segment.Source.AssertionID, segment.Source.Version, "retract")
		if err != nil {
			return zero, 0, 0, err
		}
		if latest != segment.Source.Version || retraction != nil && !query.RecordedAt.Before(retraction.RecordedAt) {
			o.Freshness = "stale"
		}
		if segment.ReviewDue != nil {
			if !query.RecordedAt.Before(*segment.ReviewDue) {
				o.Freshness = "stale"
			} else if o.Freshness != "stale" {
				o.Freshness = "current"
			}
		}
	}
	return o, 0, 0, nil
}

// Reserve conservative participant units before retained metadata or source proofs.
func (p *knowledgeStatePreparation) reserve(candidates, edges int) error {
	if p.consumed.Candidates+candidates > p.allowance.Candidates {
		return errSearchCandidateBudget
	}
	if p.consumed.Edges+edges > p.allowance.Edges {
		return errKnowledgeStateEdges
	}
	p.consumed.Candidates += candidates
	p.consumed.Edges += edges
	return nil
}

func (p *knowledgeStatePreparation) guardKnowledge(ctx context.Context, id string, revision int) error {
	var members string
	if err := p.transaction.tx.QueryRowContext(ctx, "SELECT memberships FROM knowledge_records WHERE knowledge_id=?", id).Scan(&members); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return knowledgeNotFound()
		}
		return err
	}
	// The own-object guard precedes integrity probes, including ancestor loads.
	access, err := p.store.knowledgeAuthorityAt(ctx, p.transaction.tx, p.principal, p.selector, knowledgeMetadata{id: id, members: members}, "get", revision != 0, p.snapshot, p.issued)
	if err != nil {
		return err
	}
	p.retain(access)
	if err = access.current(ctx, p.transaction.tx, p.transaction); err != nil {
		return err
	}
	return nil
}

func (p *knowledgeStatePreparation) admitKnowledge(ctx context.Context, id string, revision int) error {
	if err := p.guardKnowledge(ctx, id, revision); err != nil {
		if stateUnavailable(err) {
			return errKnowledgeStateUnavailable
		}
		return err
	}
	var sources, parents int
	err := p.transaction.tx.QueryRowContext(ctx, `SELECT r.source_count, b.parent_count FROM knowledge_records r JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id JOIN knowledge_parent_bindings b ON b.knowledge_id=r.knowledge_id AND b.revision=CASE WHEN ?=0 THEN h.revision ELSE ? END WHERE r.knowledge_id=?`, revision, revision, id).Scan(&sources, &parents)
	if err != nil {
		return stateIntegrity()
	}
	if sources < 1 || sources > domain.MaxKnowledgeSources || parents < 0 || parents > domain.MaxKnowledgeParents {
		return stateIntegrity()
	}
	if err = p.reserve(1+3*sources, sources+parents); err != nil {
		return err
	}
	rows, err := p.transaction.tx.QueryContext(ctx, `SELECT s.assertion_id,s.assertion_version FROM knowledge_sources s JOIN knowledge_heads h ON h.knowledge_id=s.knowledge_id WHERE s.knowledge_id=? AND s.revision=CASE WHEN ?=0 THEN h.revision ELSE ? END LIMIT 17`, id, revision, revision)
	if err != nil {
		return err
	}
	var refs []domain.KnowledgeSource
	for rows.Next() {
		var ref domain.KnowledgeSource
		if err = rows.Scan(&ref.AssertionID, &ref.Version); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, ref)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err = p.guardSource(ctx, ref, revision != 0); err != nil {
			return err
		}
	}
	return nil
}

// Check only identity/membership rows before source shape/lifecycle integrity.
// Protected corruption must not distinguish an unavailable participant.
func (p *knowledgeStatePreparation) guardSource(ctx context.Context, ref domain.KnowledgeSource, historical bool) error {
	var founding string
	if err := p.transaction.tx.QueryRowContext(ctx, "SELECT memberships FROM evidence_records WHERE evidence_id=?", ref.AssertionID).Scan(&founding); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errKnowledgeStateUnavailable
		}
		return err
	}
	guard := func(id, members string) error {
		object, err := provenanceObject(id, members)
		if err != nil {
			return errKnowledgeStateUnavailable
		}
		snapshot := p.snapshot
		snapshot.Objects = maps.Clone(snapshot.Objects)
		snapshot.Objects[id] = object
		ops := []string{"get"}
		if historical {
			ops = append(ops, "history")
		}
		for _, op := range ops {
			decision, err := snapshot.Resolve(p.principal, p.selector, op, p.issued)
			if err != nil || !episodePermitted(snapshot, decision, object) {
				return errKnowledgeStateUnavailable
			}
			access := &authorizedAccess{store: p.store, decision: decision}
			p.retain(knowledgeAccess{decisions: []*authorizedAccess{access}, expires: decision.ExpiresAt})
			if err = access.currentUsing(ctx, p.transaction.tx); err != nil {
				return err
			}
		}
		return nil
	}
	if err := guard(ref.AssertionID, founding); err != nil {
		return err
	}
	rows, err := p.transaction.tx.QueryContext(ctx, `SELECT v.evidence_id,e.memberships FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id=? AND (v.version=? OR v.version=a.current_version) LIMIT 2`, ref.AssertionID, ref.Version)
	if err != nil {
		return err
	}
	type member struct{ id, scopes string }
	var members []member
	for rows.Next() {
		var m member
		if err = rows.Scan(&m.id, &m.scopes); err != nil {
			rows.Close()
			return err
		}
		members = append(members, m)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, m := range members {
		if err = guard(m.id, m.scopes); err != nil {
			return err
		}
	}
	return nil
}

func statePartition(total, subjects, ordinal int) int {
	units := total / subjects
	if ordinal < total%subjects {
		units++
	}
	return units
}
