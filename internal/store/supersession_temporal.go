package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These are complete prospective SQL rows, not a capability or a read witness.
// The joint caller must establish actual metadata authority before construction.
type compositionParentRow struct {
	BindingID               string `json:"binding_id"`
	Version                 int    `json:"version"`
	Principal               string `json:"principal"`
	OperationID             string `json:"operation_id"`
	TimelineID              string `json:"timeline_id"`
	BeforeRevision          int    `json:"before_revision"`
	ResultRevision          int    `json:"result_revision"`
	TargetSegmentID         string `json:"target_segment_id"`
	RecordedAt              int64  `json:"recorded_at"`
	OuterFingerprint        string `json:"outer_fingerprint"`
	SupersessionFingerprint string `json:"supersession_fingerprint"`
	TemporalFingerprint     string `json:"temporal_fingerprint"`
	CaptureSHA256           string `json:"capture_sha256"`
	NotificationSHA256      string `json:"notification_sha256"`
	Request                 string `json:"request"`
	Selector                string `json:"selector"`
	Receipt                 string `json:"receipt"`
	OldRole                 string `json:"old_role"`
	NewRole                 string `json:"new_role"`
}

type compositionRoleRow struct {
	BindingID string `json:"binding_id"`
	compositionNotificationRole
}

type compositionSupersessionMarker struct {
	Principal            string `json:"principal"`
	CommandID            string `json:"command_id"`
	CompositionBindingID string `json:"composition_binding_id"`
}

type compositionTemporalMarker struct {
	TimelineID           string `json:"timeline_id"`
	Revision             int    `json:"revision"`
	CompositionBindingID string `json:"composition_binding_id"`
}

type compositionMetadataCandidate struct {
	Parent        compositionParentRow          `json:"parent"`
	Roles         [2]compositionRoleRow         `json:"roles"`
	Supersession  compositionSupersessionMarker `json:"supersession_child"`
	Temporal      compositionTemporalMarker     `json:"temporal_child"`
	BeforeFrame   compositionNotificationFrame  `json:"before_frame"`
	ResultFrame   compositionNotificationFrame  `json:"result_frame"`
	RelationGuard scopepolicy.Guard             `json:"relation_guard"`
	GuardRevision int                           `json:"guard_revision"`
	Memberships   []membershipCandidate         `json:"memberships"`
	Capture       *supersessionCapture          `json:"capture"`
	Notification  compositionNotificationRow    `json:"notification"`
}

type compositionWrite struct {
	Parent       compositionParentRow
	Roles        [2]compositionRoleRow
	Notification compositionNotificationRow
	Receipt      domain.SupersessionTemporalReceipt
	Candidates   [7]json.RawMessage
}

type compositionFresh struct {
	Write    compositionWrite
	Inputs   compositionNotificationInputs
	Prepared supersessionPrepared
	Root     string
}

// Requested authority is tied to this exact owner and canonical request. It is
// established before retry discovery and reused by fresh preparation; a retry
// must additionally authorize its actual stored participants and frame sources.
type compositionRequestedAuthority struct {
	origin                  *compositionRequestedOrigin
	owner                   *compositionPreparation
	tx                      *sql.Tx
	fingerprint             string
	supersessionFingerprint string
	temporalFingerprint     string
	snapshot                scopepolicy.Snapshot
	write                   scopepolicy.Decision
	read                    scopepolicy.Decision
	root                    string
	roles                   []domain.TemporalSegment
	roleInfos               []temporalSource
}

// SupersedeTemporal binds the opt-in supersession and temporal revision in one
// owned transaction. An error after COMMIT may withhold an already durable ACK.
func (s *Store) SupersedeTemporal(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand, admit scopepolicy.Admission) (receipt domain.SupersessionTemporalReceipt, retErr error) {
	request, retErr = domain.NormalizeSupersessionTemporal(request)
	if retErr != nil {
		return receipt, retErr
	}
	if !scopepolicy.Text(principal) || selector == nil || admit == nil {
		return receipt, domain.Invalid("principal, explicit selector and admission are required")
	}
	canonical := *selector
	canonical.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(canonical.RelatedScopes)
	// The budget includes waiting for the authority lock, not just SQL time.
	p := newCompositionPreparation(ctx, s)
	defer p.close()
	s.authority.Lock()
	defer s.authority.Unlock()
	if retErr = p.clocks(); retErr != nil {
		return receipt, retErr
	}
	g, err := s.beginLeaseTransaction(p.budget)
	if err != nil {
		if clockErr := p.clocks(); clockErr != nil {
			err = clockErr
		}
		return receipt, err
	}
	p.tx = g.tx
	var w *compositionPersistence
	defer func() {
		cleanupErr := g.close()
		var clockErr error
		if w != nil {
			clockErr = w.clocks()
		} else {
			clockErr = p.clocks()
		}
		if clockErr != nil {
			retErr = clockErr
		} else if retErr == nil && cleanupErr != nil {
			retErr = cleanupErr
		}
		if retErr != nil {
			receipt = domain.SupersessionTemporalReceipt{}
		}
	}()
	requested, err := s.authorizeCompositionRequested(p, principal, &canonical, request)
	if err != nil {
		return receipt, err
	}
	probe, err := s.probeCompositionRetry(p, principal, &canonical, request, requested)
	if err != nil {
		return receipt, err
	}
	stored, err := s.authorizeCompositionStored(p, g, principal, &canonical, request, requested, probe)
	if err != nil {
		return receipt, err
	}
	retry, err := stored.verifyRetry(principal, &canonical, request)
	if err != nil {
		return receipt, err
	}
	if retry != nil {
		return retry.finish(admit)
	}
	fresh, err := s.prepareCompositionFreshAuthorized(p, principal, &canonical, request, requested)
	if err != nil {
		return receipt, err
	}
	if err = admitCompositionWrite(p, fresh.Write.Candidates, admit); err != nil {
		return receipt, err
	}
	w, err = newCompositionPersistence(p, g)
	if err != nil {
		return receipt, err
	}
	in, v := fresh.Inputs, fresh.Write
	binding := v.Parent.BindingID
	if err = persistSupersessionResultArmed(w.ctx, w.tx, principal, request.Supersession,
		in.Command.Fingerprint, []byte(in.Command.Request), v.Receipt.Supersession,
		fresh.Prepared, in.Command.Sequence, in.Capture, &binding, w); err != nil {
		return receipt, err
	}
	for _, event := range []string{fresh.Prepared.oldEvent, fresh.Prepared.newEvent, fresh.Prepared.edgeEvent} {
		if err = s.captureSoloEventAuthority(w.ctx, w.tx, event, func(candidate any) error {
			return admitAuthorization(w.ctx, admit, candidate)
		}); err != nil {
			return receipt, err
		}
	}
	if err = persistTemporalResultArmed(w.ctx, w.tx, principal, v.Parent.TemporalFingerprint,
		fresh.Root, request.Temporal, v.Parent.BeforeRevision, v.Receipt.Temporal, in.ResultFrame.Segments, &binding, w); err != nil {
		return receipt, err
	}
	if err = persistCompositionMetadata(w, v); err != nil {
		return receipt, err
	}
	if err = w.fence(w.expected); err != nil {
		return receipt, err
	}
	if err = g.commit(); err != nil {
		return receipt, err
	}
	if err = w.clocks(); err != nil {
		return receipt, err
	}
	return v.Receipt, nil
}

func (s *Store) compositionResolveAtoms(p *compositionPreparation, snapshot scopepolicy.Snapshot, principal string, selector *scopepolicy.Selector, operation string, ids ...string) (scopepolicy.Decision, error) {
	decision, err := snapshot.Resolve(principal, selector, operation, time.Now().UTC())
	if err != nil {
		return scopepolicy.Decision{}, err
	}
	if err = p.register(compositionAtoms, decision); err != nil {
		return scopepolicy.Decision{}, err
	}
	if !supersessionPermission(decision, ids...) {
		return scopepolicy.Decision{}, domain.Fail("not_found", "supersession participant is unavailable")
	}
	return decision, nil
}

// Authorize requested identities only. Current-head/CAS, claimed role Evidence,
// and protected child payload checks belong after stored-authority retry dispatch.
func (s *Store) authorizeCompositionRequested(p *compositionPreparation, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand) (result compositionRequestedAuthority, retErr error) {
	if p == nil {
		return compositionRequestedAuthority{}, compositionUnavailable()
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = compositionRequestedAuthority{}, p.refuse(retErr)
		}
	}()
	if err := p.checkUnarmed(); err != nil {
		return compositionRequestedAuthority{}, err
	}
	if s == nil || p.store != s {
		return compositionRequestedAuthority{}, compositionUnavailable()
	}
	fingerprint, ssFingerprint, temporalFP, err := compositionRequestFingerprints(principal, selector, request)
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	snapshot, _, err := s.authorizationSnapshotPrepared(p.ctx, p.tx, p)
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	write, err := s.compositionResolveAtoms(p, snapshot, principal, selector, "relation_write", request.Supersession.OldID, request.Supersession.NewID)
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	read, err := s.compositionResolveAtoms(p, snapshot, principal, selector, "get", request.Supersession.OldID, request.Supersession.NewID)
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	var root string
	err = compositionQueryRow(p.ctx, p.tx, p, "SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?", request.Temporal.TimelineID).Scan(&root)
	if errors.Is(err, sql.ErrNoRows) {
		info, loadErr := temporalLoadSourcePrepared(p.ctx, p.tx, p, domain.TemporalReference{AssertionID: request.Temporal.TimelineID, Version: 1})
		if loadErr != nil {
			return compositionRequestedAuthority{}, loadErr
		}
		root, err = info.EvidenceID, nil
	}
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	roles := []domain.TemporalSegment{{Source: domain.TemporalReference{AssertionID: request.Roles[0].AssertionID, Version: request.Roles[0].AssertionVersion}},
		{Source: domain.TemporalReference{AssertionID: request.Roles[1].AssertionID, Version: request.Roles[1].AssertionVersion}},
		{Source: domain.TemporalReference{AssertionID: request.Temporal.TimelineID, Version: 1}}}
	if _, _, _, err = s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, request.Temporal.TimelineID, root, roles, "write"); err != nil {
		return compositionRequestedAuthority{}, err
	}
	_, roleInfos, _, err := s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, request.Temporal.TimelineID, root, roles, "get")
	if err != nil {
		return compositionRequestedAuthority{}, err
	}
	return compositionRequestedAuthority{origin: newCompositionRequestedOrigin(p, fingerprint, ssFingerprint, temporalFP), owner: p, tx: p.tx, fingerprint: fingerprint, supersessionFingerprint: ssFingerprint,
		temporalFingerprint: temporalFP, snapshot: snapshot, write: write, read: read, root: root,
		roles: roles, roleInfos: roleInfos}, nil
}

// Prepare a new operation only. The joint caller must dispatch complete managed
// retry verification before this path; an existing child never falls through to
// CAS or ordinary attachment here. Nothing admits, arms, writes or commits.
func (s *Store) prepareCompositionFresh(p *compositionPreparation, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand) (compositionFresh, error) {
	authority, err := s.authorizeCompositionRequested(p, principal, selector, request)
	if err != nil {
		return compositionFresh{}, err
	}
	return s.prepareCompositionFreshAuthorized(p, principal, selector, request, authority)
}

func (s *Store) prepareCompositionFreshAuthorized(p *compositionPreparation, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand, authority compositionRequestedAuthority) (result compositionFresh, retErr error) {
	if p == nil {
		return compositionFresh{}, compositionUnavailable()
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = compositionFresh{}, p.refuse(retErr)
		}
	}()
	if err := p.checkUnarmed(); err != nil {
		return compositionFresh{}, err
	}
	if s == nil || p.store != s || authority.owner != p || authority.tx != p.tx {
		return compositionFresh{}, compositionUnavailable()
	}
	fingerprint, ssFingerprint, temporalFP, err := compositionRequestFingerprints(principal, selector, request)
	if err != nil {
		return compositionFresh{}, err
	}
	if authority.fingerprint != fingerprint || authority.supersessionFingerprint != ssFingerprint || authority.temporalFingerprint != temporalFP {
		return compositionFresh{}, compositionUnavailable()
	}
	snapshot, write, read := authority.snapshot, authority.write, authority.read
	root, roles, roleInfos := authority.root, authority.roles, authority.roleInfos
	// A retained operation never depends on the live timeline head. Hydrate it
	// only after the public caller has dispatched canonical retry verification.
	var current int
	err = compositionQueryRow(p.ctx, p.tx, p, "SELECT current_revision FROM temporal_assertions WHERE timeline_id=?", request.Temporal.TimelineID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		current, err = 0, nil
	}
	if err != nil {
		return compositionFresh{}, err
	}
	// Requested sources are authorized before timeline existence/revision errors.
	if current < 1 || current > domain.MaxTemporalRevisions {
		return compositionFresh{}, domain.Fail("conflict", "an existing temporal frame is required")
	}
	prior, err := temporalSegmentsPrepared(p.ctx, p.tx, p, request.Temporal.TimelineID, current)
	if err != nil {
		return compositionFresh{}, err
	}
	allSources := append(append([]domain.TemporalSegment{}, prior...), domain.TemporalSegment{Source: request.Temporal.Source})
	if _, _, _, err = s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, request.Temporal.TimelineID, root, allSources, "write"); err != nil {
		return compositionFresh{}, err
	}
	_, infos, _, err := s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, request.Temporal.TimelineID, root, allSources, "get")
	if err != nil {
		return compositionFresh{}, err
	}
	// Identity-only collision discovery cannot hydrate a denied canonical child.
	// Every existing child requires the separate full retry verifier.
	var collision bool
	if err = compositionQueryRow(p.ctx, p.tx, p, `SELECT EXISTS(SELECT 1 FROM supersession_commands WHERE principal=? AND command_id=?)
OR EXISTS(SELECT 1 FROM temporal_frames WHERE timeline_id=? AND command_id=?)`, principal, request.OperationID, request.Temporal.TimelineID, request.OperationID).Scan(&collision); err != nil {
		return compositionFresh{}, err
	}
	if collision {
		return compositionFresh{}, compositionUnavailable()
	}
	if current != request.Temporal.ExpectedRevision || current >= domain.MaxTemporalRevisions {
		return compositionFresh{}, domain.Fail("conflict", "temporal revision changed")
	}
	if len(roleInfos) != 3 || len(infos) != len(prior)+1 || roleInfos[2].EvidenceID != root {
		return compositionFresh{}, compositionUnavailable()
	}
	for i, role := range request.Roles {
		if roleInfos[i].EvidenceID != role.EvidenceID {
			return compositionFresh{}, domain.Fail("conflict", "temporal role Evidence changed")
		}
	}
	if roleInfos[1].Current != request.Roles[1].AssertionVersion {
		return compositionFresh{}, domain.Fail("conflict", "successor Assertion head changed")
	}
	var targetMatches bool
	for _, segment := range prior {
		if segment.ID == request.Temporal.TargetSegmentID {
			targetMatches = segment.Source == roles[0].Source
		}
	}
	if !targetMatches {
		return compositionFresh{}, domain.Fail("conflict", "temporal target differs from the old role")
	}
	beforeFrame, err := compositionLoadFramePrepared(p.ctx, p.tx, p, request.Temporal.TimelineID, current)
	if err != nil {
		return compositionFresh{}, err
	}
	if err = write.InitialMemberships(request.Supersession.Memberships); err != nil {
		return compositionFresh{}, err
	}
	var count int
	if err = compositionQueryRow(p.ctx, p.tx, p, "SELECT count(*) FROM (SELECT 1 FROM supersession_commands LIMIT ?)", supersessionMaxCommands).Scan(&count); err != nil {
		return compositionFresh{}, err
	}
	if count >= supersessionMaxCommands {
		return compositionFresh{}, domain.Fail("not_available", "supersession receipt quota reached")
	}
	if err = s.supersessionGraphPrepared(p.ctx, p.tx, p, snapshot, read, request.Supersession.OldID, request.Supersession.NewID); err != nil {
		return compositionFresh{}, err
	}
	if err = compositionQueryRow(p.ctx, p.tx, p, "SELECT count(*) FROM supersession_commands WHERE old_id=?", request.Supersession.OldID).Scan(&count); err != nil {
		return compositionFresh{}, err
	}
	if count != 0 {
		return compositionFresh{}, domain.Fail("conflict", "participant already has a replacement")
	}
	old, err := supersessionAtomPrepared(p.ctx, p.tx, p, request.Supersession.OldID)
	if err != nil {
		return compositionFresh{}, err
	}
	new, err := supersessionAtomPrepared(p.ctx, p.tx, p, request.Supersession.NewID)
	if err != nil {
		return compositionFresh{}, err
	}
	if old.Revision != request.Supersession.OldRevision || new.Revision != request.Supersession.NewRevision || old.Status != "active" || new.Status != "active" {
		return compositionFresh{}, domain.Fail("conflict", "participant revision or active state changed")
	}
	now := temporalNow()
	if now.Before(old.UpdatedAt) || now.Before(new.UpdatedAt) {
		return compositionFresh{}, domain.Fail("conflict", "server time precedes participant state")
	}
	segments, err := prepareTemporalSegments(prior, request.Temporal, infos)
	if err != nil {
		return compositionFresh{}, err
	}
	allInfos := append(append([]temporalSource{}, infos...), roleInfos...)
	temporalReceipt, err := prepareTemporalReceiptPrepared(p.ctx, p.tx, p, request.Temporal, current, allInfos, now)
	if err != nil {
		return compositionFresh{}, err
	}
	prepared, err := prepareSupersession(principal, request.Supersession, snapshot, old, new, now)
	if err != nil {
		return compositionFresh{}, err
	}
	for _, operation := range []string{"relation_write", "get"} {
		if _, err = s.compositionResolveAtoms(p, prepared.post, principal, selector, operation, prepared.edge.ID, old.ID, new.ID); err != nil {
			return compositionFresh{}, err
		}
	}
	receipt := domain.SupersessionReceipt{Version: domain.SupersessionVersion, CommandID: request.OperationID, CorrelationID: prepared.correlation,
		RelationID: prepared.edge.ID, OldID: old.ID, OldRevision: prepared.old.Revision, NewID: new.ID, NewRevision: prepared.new.Revision}
	var sequence int64
	if err = compositionQueryRow(p.ctx, p.tx, p, "SELECT coalesce(max(change_sequence),0)+1 FROM supersession_commands").Scan(&sequence); err != nil {
		return compositionFresh{}, err
	}
	capture, err := buildSupersessionCapturePrepared(p.ctx, p.tx, p, principal, receipt, sequence, snapshot, prepared.post, old, new,
		prepared.old, prepared.new, prepared.edge, prepared.oldEvent, prepared.newEvent, prepared.edgeEvent)
	if err != nil {
		return compositionFresh{}, err
	}
	binding, err := newIntakeID()
	if err != nil {
		return compositionFresh{}, err
	}
	rawRequest, err := json.Marshal(request.Supersession)
	if err != nil {
		return compositionFresh{}, err
	}
	in := compositionNotificationInputs{BindingID: binding, Principal: principal, Selector: selector, Request: request,
		Command: supersessionCommand{Principal: principal, Fingerprint: ssFingerprint, Request: string(rawRequest), Receipt: receipt,
			OldEvent: prepared.oldEvent, NewEvent: prepared.newEvent, EdgeEvent: prepared.edgeEvent, Recorded: now.UnixMicro(), Sequence: sequence},
		Capture: capture, RoleSources: [2]temporalSource{roleInfos[0], roleInfos[1]}, BeforeFrame: beforeFrame,
		ResultFrame: compositionNotificationFrame{TimelineID: request.Temporal.TimelineID, Revision: temporalReceipt.Revision,
			CommandID: request.OperationID, Principal: principal, Fingerprint: temporalFP, ChangeKind: request.Temporal.Kind, Arrival: request.Temporal.Arrival,
			TargetSegmentID: request.Temporal.TargetSegmentID, RecordedAt: now.UnixMicro(), Segments: segments}}
	writeRows, err := buildCompositionWrite(p.ctx, in, prepared, root)
	if err != nil {
		return compositionFresh{}, err
	}
	return compositionFresh{Write: writeRows, Inputs: in, Prepared: prepared, Root: root}, nil
}

// Build all seven complete immutable snapshots before invoking WritePolicy.
// Reuse ordinary serializers so their three SS and one temporal partitions do
// not silently change. This helper performs no SQL, authority lookup or arming.
func buildCompositionWrite(ctx context.Context, in compositionNotificationInputs, prepared supersessionPrepared, rootEvidence string) (compositionWrite, error) {
	var zero compositionWrite
	row, err := buildCompositionNotification(in)
	if err != nil {
		return zero, err
	}
	n, err := decodeCompositionNotification(row)
	if err != nil || domain.ValidateID(rootEvidence) != nil {
		return zero, compositionUnavailable()
	}
	c, r := in.Command, in.Command.Receipt
	if prepared.old.ID != r.OldID || prepared.old.Revision != r.OldRevision || prepared.old.Status != "superseded" ||
		prepared.new.ID != r.NewID || prepared.new.Revision != r.NewRevision || prepared.new.Status != "active" ||
		prepared.edge.ID != r.RelationID || prepared.edge.Revision != 1 || prepared.edge.Status != "active" ||
		prepared.correlation != r.CorrelationID || prepared.oldEvent != c.OldEvent || prepared.newEvent != c.NewEvent || prepared.edgeEvent != c.EdgeEvent {
		return zero, compositionUnavailable()
	}
	for _, atom := range []domain.Atom{prepared.old, prepared.new, prepared.edge} {
		if !compositionTimeValid(&atom.UpdatedAt) || atom.UpdatedAt.UnixMicro() != c.Recorded {
			return zero, compositionUnavailable()
		}
	}
	for i, atom := range []domain.Atom{prepared.old, prepared.new} {
		raw, marshalErr := json.Marshal(atom)
		witness := in.Capture.Old
		if i == 1 {
			witness = in.Capture.New
		}
		if marshalErr != nil {
			return zero, compositionUnavailable()
		}
		if _, err = reconstructSupersessionBefore(witness, raw); err != nil {
			return zero, compositionUnavailable()
		}
	}
	edgeRaw, err := json.Marshal(prepared.edge)
	guard := scopepolicy.Guard{EvidenceState: "available", RelationType: "supersedes", Endpoints: []string{r.OldID, r.NewID}}
	if err != nil || supersessionCaptureDigest(edgeRaw) != in.Capture.EdgeSHA256 || !reflect.DeepEqual(prepared.guard, guard) ||
		len(prepared.memberships) != len(in.Request.Supersession.Memberships) {
		return zero, compositionUnavailable()
	}
	for i, membership := range prepared.memberships {
		expected := membershipCandidate{r.RelationID, in.Request.Supersession.Memberships[i], true, 1, in.Principal,
			in.Request.Supersession.Reason, scopepolicy.Version, c.Recorded, "insert"}
		if membership != expected {
			return zero, compositionUnavailable()
		}
	}
	var edgeCapture *supersessionDisclosureCapture
	for i := range in.Capture.ResultClosure {
		if in.Capture.ResultClosure[i].ID == r.RelationID {
			edgeCapture = &in.Capture.ResultClosure[i]
		}
	}
	// Captured disclosure closures sort endpoint IDs canonically; the ordinary
	// prospective relation guard preserves the requested old/new role order.
	captureGuard := guard
	captureGuard.Endpoints = append([]string{}, guard.Endpoints...)
	slices.Sort(captureGuard.Endpoints)
	if edgeCapture == nil || edgeCapture.Revision != 1 || edgeCapture.GuardRevision != 1 || !reflect.DeepEqual(edgeCapture.Guard, captureGuard) ||
		len(edgeCapture.Memberships) != len(prepared.memberships) {
		return zero, compositionUnavailable()
	}
	for i, membership := range edgeCapture.Memberships {
		if membership != (scopepolicy.Membership{Scope: prepared.memberships[i].Scope, Revision: 1}) {
			return zero, compositionUnavailable()
		}
	}
	result := compositionWrite{Notification: row, Receipt: domain.SupersessionTemporalReceipt{Version: 1, Supersession: r,
		Temporal: domain.TemporalReceipt{TimelineID: n.ResultFrame.TimelineID, Revision: n.ResultFrame.Revision, RecordedAt: time.UnixMicro(c.Recorded).UTC()}}}
	requestRaw, requestErr := json.Marshal(in.Request)
	selectorRaw, selectorErr := json.Marshal(in.Selector)
	receiptRaw, receiptErr := json.Marshal(result.Receipt)
	if requestErr != nil || selectorErr != nil || receiptErr != nil {
		return zero, compositionUnavailable()
	}
	result.Parent = compositionParentRow{in.BindingID, 1, in.Principal, in.Request.OperationID, n.ResultFrame.TimelineID,
		n.BeforeFrame.Revision, n.ResultFrame.Revision, in.Request.Temporal.TargetSegmentID, c.Recorded, n.OuterFingerprint,
		n.SupersessionFingerprint, n.TemporalFingerprint, n.CaptureSHA256, row.SHA256, string(requestRaw), string(selectorRaw), string(receiptRaw), "old", "new"}
	for i, role := range n.Roles {
		result.Roles[i] = compositionRoleRow{in.BindingID, role}
	}
	candidate := compositionMetadataCandidate{result.Parent, result.Roles,
		compositionSupersessionMarker{in.Principal, in.Request.OperationID, in.BindingID},
		compositionTemporalMarker{n.ResultFrame.TimelineID, n.ResultFrame.Revision, in.BindingID}, n.BeforeFrame, n.ResultFrame,
		prepared.guard, 1, prepared.memberships, in.Capture, row}
	count := 0
	collect := func(_ context.Context, raw json.RawMessage) error {
		if count >= len(result.Candidates) {
			return compositionUnavailable()
		}
		result.Candidates[count] = bytes.Clone(raw)
		count++
		return nil
	}
	if err = admitSupersessionResult(ctx, collect, in.Principal, in.Request.Supersession, c.Fingerprint, r, prepared, c.Sequence); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, collect, in.Capture); err != nil {
		return zero, err
	}
	if err = admitTemporalResult(ctx, collect, in.Principal, n.TemporalFingerprint, rootEvidence, in.Request.Temporal, result.Receipt.Temporal, in.ResultFrame.Segments); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, collect, candidate); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, collect, row); err != nil {
		return zero, err
	}
	if count != len(result.Candidates) {
		return zero, compositionUnavailable()
	}
	return result, nil
}

// Every candidate already exists before the first callback; each callback gets
// a separate copy and remains inside the conjunction of original decisions.
// A refusal poisons preparation, so this owner cannot subsequently arm or write.
func admitCompositionWrite(p *compositionPreparation, candidates [7]json.RawMessage, admission scopepolicy.Admission) error {
	if p == nil {
		return compositionUnavailable()
	}
	if err := p.checkUnarmed(); err != nil {
		return err
	}
	var atoms, temporal bool
	for _, decision := range p.issued {
		atoms = atoms || decision.namespace == compositionAtoms
		temporal = temporal || decision.namespace == compositionTemporal
	}
	if !atoms || !temporal {
		return p.refuse(domain.Fail("policy_unavailable", "composition authority is incomplete"))
	}
	if admission == nil {
		return p.refuse(domain.Fail("policy_rejected", "complete candidate admission is required"))
	}
	for _, raw := range candidates {
		if len(raw) == 0 || len(raw) > domain.MaxContentBytes || !json.Valid(raw) {
			return p.refuse(domain.Invalid("candidate exceeds bounded policy envelope"))
		}
	}
	for _, raw := range candidates {
		if err := p.checkUnarmed(); err != nil {
			return err
		}
		err := admission(p.ctx, bytes.Clone(raw))
		if fenceErr := p.checkUnarmed(); fenceErr != nil {
			return fenceErr
		}
		if err != nil {
			return p.refuse(err)
		}
	}
	return nil
}

// Persist the already admitted parent, roles and notification after both marked
// children exist. This helper owns neither admission nor COMMIT. There is no nil
// owner fallback: these rows belong only to the armed joint transaction.
func persistCompositionMetadata(w *compositionPersistence, v compositionWrite) error {
	if w == nil {
		return compositionUnavailable()
	}
	if err := w.fence(w.expected); err != nil {
		return err
	}
	// Actual SQL values must still be the complete values in the independently
	// admitted sixth and seventh snapshots, including their canonical JSON bytes.
	var metadata compositionMetadataCandidate
	if err := json.Unmarshal(v.Candidates[5], &metadata); err != nil {
		return w.refuse(compositionUnavailable())
	}
	metadataRaw, metadataErr := json.Marshal(metadata)
	notificationRaw, notificationErr := json.Marshal(v.Notification)
	if metadataErr != nil || notificationErr != nil || !bytes.Equal(metadataRaw, v.Candidates[5]) ||
		!bytes.Equal(notificationRaw, v.Candidates[6]) || metadata.Parent != v.Parent ||
		metadata.Roles != v.Roles || metadata.Notification != v.Notification {
		return w.refuse(compositionUnavailable())
	}
	p := v.Parent
	if _, err := compositionExec(w.ctx, w.tx, w, 0, true, `INSERT INTO supersession_temporal_compositions(
binding_id,version,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id,recorded_at,
outer_fingerprint,supersession_fingerprint,temporal_fingerprint,capture_sha256,notification_sha256,request,selector,receipt,old_role,new_role)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.BindingID, p.Version, p.Principal, p.OperationID, p.TimelineID,
		p.BeforeRevision, p.ResultRevision, p.TargetSegmentID, p.RecordedAt, p.OuterFingerprint, p.SupersessionFingerprint,
		p.TemporalFingerprint, p.CaptureSHA256, p.NotificationSHA256, p.Request, p.Selector, p.Receipt, p.OldRole, p.NewRole); err != nil {
		return err
	}
	for _, role := range v.Roles {
		if _, err := compositionExec(w.ctx, w.tx, w, 0, true, `INSERT INTO supersession_temporal_roles(
binding_id,role,atom_id,before_revision,result_revision,event_id,assertion_id,assertion_version,evidence_id)
VALUES(?,?,?,?,?,?,?,?,?)`, role.BindingID, role.Role, role.AtomID, role.BeforeRevision, role.ResultRevision,
			role.EventID, role.AssertionID, role.AssertionVersion, role.EvidenceID); err != nil {
			return err
		}
	}
	n := v.Notification
	_, err := compositionExec(w.ctx, w.tx, w, 0, true, `INSERT INTO supersession_temporal_notifications(
binding_id,version,notification,notification_sha256) VALUES(?,?,?,?)`, n.BindingID, n.Version, n.Notification, n.SHA256)
	return err
}
