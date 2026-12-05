package store

import (
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The preparation's separate mint record seals the scalar pair and original
// authority. Copying an owner or replacing its receipt cannot mint a retry.
type compositionVerifiedRetry struct {
	preparation *compositionPreparation
	authority   *compositionStoredAuthority
	retained    domain.SupersessionTemporalReceipt
}

type compositionVerifiedRetrySeal struct {
	owner     *compositionVerifiedRetry
	authority *compositionStoredAuthority
	retained  domain.SupersessionTemporalReceipt
	issued    []compositionIssued
	started   bool
}

func compositionDecodeCanonical(raw string, out any) error {
	if len(raw) == 0 || len(raw) > domain.MaxContentBytes {
		return compositionUnavailable()
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return compositionUnavailable()
	}
	canonical, err := json.Marshal(out)
	if err != nil || string(canonical) != raw {
		return compositionUnavailable()
	}
	return nil
}

// No request-supplied references are followed. Every SQL key comes from the
// actual authorized identity probe; canonical content must agree with it.
func (a *compositionStoredAuthority) verifyRetry(principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand) (result *compositionVerifiedRetry, retErr error) {
	if a == nil || a.preparation == nil {
		return nil, compositionUnavailable()
	}
	p := a.preparation
	if p.failure != nil {
		return nil, p.failure
	}
	if err := p.clocks(); err != nil {
		return nil, p.refuse(err)
	}
	fp, ssFP, tFP, err := compositionRequestFingerprints(principal, selector, request)
	if err != nil || fp != a.fingerprint || ssFP != a.ssFP || tFP != a.tFP {
		return nil, p.refuse(compositionUnavailable())
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	defer func() {
		if err := a.check(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = nil, p.refuse(retErr)
		} else if result != nil {
			p.verifiedRetries = append(p.verifiedRetries, compositionVerifiedRetrySeal{
				owner: result, authority: a, retained: result.retained, issued: slices.Clone(a.issued)})
		}
	}()
	switch a.probe.state {
	case compositionRetryFresh:
		return nil, nil
	case compositionRetryOrdinaryCollision:
		return nil, domain.Fail("conflict", "composition command identity is already used")
	case compositionRetryManaged:
		if len(a.probe.parents) != 1 || len(a.probe.supersessions) != 1 || len(a.probe.frames) != 1 || len(a.probe.beforeFrames) != 1 {
			return nil, compositionUnavailable()
		}
	default:
		return nil, compositionUnavailable()
	}
	identity, ss := a.probe.parents[0], a.probe.supersessions[0]
	for _, query := range []string{
		"SELECT count(*) FROM supersession_commands WHERE composition_binding_id=?",
		"SELECT count(*) FROM temporal_frames WHERE composition_binding_id=?",
	} {
		var count int
		if err := compositionQueryRow(p.ctx, p.tx, p, query, identity.binding).Scan(&count); err != nil || count != 1 {
			return nil, compositionUnavailable()
		}
	}
	var parent compositionParentRow
	err = compositionQueryRow(p.ctx, p.tx, p, `SELECT binding_id,version,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id,recorded_at,
outer_fingerprint,supersession_fingerprint,temporal_fingerprint,capture_sha256,notification_sha256,request,selector,receipt,old_role,new_role
FROM supersession_temporal_compositions WHERE binding_id=?`, identity.binding).Scan(
		&parent.BindingID, &parent.Version, &parent.Principal, &parent.OperationID, &parent.TimelineID,
		&parent.BeforeRevision, &parent.ResultRevision, &parent.TargetSegmentID, &parent.RecordedAt,
		&parent.OuterFingerprint, &parent.SupersessionFingerprint, &parent.TemporalFingerprint,
		&parent.CaptureSHA256, &parent.NotificationSHA256, &parent.Request, &parent.Selector, &parent.Receipt, &parent.OldRole, &parent.NewRole)
	if err != nil || parent.BindingID != identity.binding || parent.Principal != identity.principal || parent.OperationID != identity.operation ||
		parent.TimelineID != identity.timeline || parent.BeforeRevision != identity.before || parent.ResultRevision != identity.result || parent.TargetSegmentID != identity.target {
		return nil, compositionUnavailable()
	}
	parentRaw, err := json.Marshal(parent)
	if err != nil || len(parentRaw) > domain.MaxContentBytes {
		return nil, compositionUnavailable()
	}
	var stored domain.SupersessionTemporalCommand
	var storedSelector *scopepolicy.Selector
	var retained domain.SupersessionTemporalReceipt
	if compositionDecodeCanonical(parent.Request, &stored) != nil || compositionDecodeCanonical(parent.Selector, &storedSelector) != nil ||
		compositionDecodeCanonical(parent.Receipt, &retained) != nil {
		return nil, compositionUnavailable()
	}
	storedFP, storedSSFP, storedTFP, err := compositionRequestFingerprints(parent.Principal, storedSelector, stored)
	if err != nil || parent.Version != 1 || parent.OldRole != "old" || parent.NewRole != "new" ||
		stored.OperationID != identity.operation || stored.Temporal.TimelineID != identity.timeline ||
		stored.Temporal.ExpectedRevision != identity.before || stored.Temporal.TargetSegmentID != identity.target ||
		stored.Supersession.OldID != ss.oldID || stored.Supersession.NewID != ss.newID ||
		stored.Supersession.OldRevision+1 != ss.oldRevision || stored.Supersession.NewRevision+1 != ss.newRevision ||
		storedFP != parent.OuterFingerprint || storedSSFP != parent.SupersessionFingerprint || storedTFP != parent.TemporalFingerprint || len(identity.roles) != 2 {
		return nil, compositionUnavailable()
	}
	for i, role := range stored.Roles {
		actual := identity.roles[i]
		if role.Role != actual.Role || role.AtomID != actual.AtomID || role.BeforeRevision != actual.BeforeRevision ||
			role.AssertionID != actual.AssertionID || role.AssertionVersion != actual.AssertionVersion || role.EvidenceID != actual.EvidenceID {
			return nil, compositionUnavailable()
		}
	}
	actualSS, found, err := compositionSupersessionIdentityPrepared(p, ss.principal, ss.command)
	if err != nil || !found || actualSS != ss || !ss.binding.Valid || ss.binding.String != identity.binding {
		return nil, compositionUnavailable()
	}
	command, err := readSupersessionPrepared(compositionQueryRow(p.ctx, p.tx, p,
		"SELECT "+supersessionColumns+" FROM supersession_commands WHERE principal=? AND command_id=?", ss.principal, ss.command), p)
	if err != nil || command.Principal != ss.principal || command.Receipt.CommandID != ss.command ||
		command.Receipt.OldID != ss.oldID || command.Receipt.NewID != ss.newID || command.Receipt.RelationID != ss.relationID ||
		command.Receipt.OldRevision != ss.oldRevision || command.Receipt.NewRevision != ss.newRevision {
		return nil, compositionUnavailable()
	}
	snapshot, _, err := a.store.authorizationSnapshotPrepared(p.ctx, p.tx, p)
	if err != nil {
		return nil, err
	}
	if err = verifySupersessionPrepared(p.ctx, p.tx, p, snapshot, command); err != nil {
		return nil, err
	}
	capture, err := loadSupersessionCapturePrepared(p.ctx, p.tx, p, command)
	if err != nil {
		return nil, err
	}
	before, err := a.frame(identity.timeline, identity.before)
	if err != nil {
		return nil, err
	}
	after, err := a.frame(identity.timeline, identity.result)
	if err != nil {
		return nil, err
	}
	actualFrame, found, err := compositionFrameIdentityPrepared(p, identity.timeline, "", identity.result)
	if err != nil || !found || actualFrame.command != a.probe.frames[0].command ||
		actualFrame.principal != a.probe.frames[0].principal || actualFrame.revision != identity.result ||
		!actualFrame.binding.Valid || actualFrame.binding.String != identity.binding {
		return nil, compositionUnavailable()
	}
	roles, err := compositionRolesIdentityPrepared(p, identity.binding)
	if err != nil || !reflect.DeepEqual(roles, identity.roles) {
		return nil, compositionUnavailable()
	}
	var sources [2]temporalSource
	for i, role := range roles {
		sources[i], err = temporalLoadSourcePrepared(p.ctx, p.tx, p, domain.TemporalReference{AssertionID: role.AssertionID, Version: role.AssertionVersion})
		if err != nil {
			return nil, err
		}
	}
	expectedNotification, err := buildCompositionNotification(compositionNotificationInputs{
		BindingID: identity.binding, Principal: identity.principal, Selector: storedSelector, Request: stored,
		Command: command, Capture: capture, RoleSources: sources, BeforeFrame: before, ResultFrame: after})
	if err != nil {
		return nil, err
	}
	var notification compositionNotificationRow
	err = compositionQueryRow(p.ctx, p.tx, p, `SELECT binding_id,version,notification,notification_sha256
FROM supersession_temporal_notifications WHERE binding_id=?`, identity.binding).
		Scan(&notification.BindingID, &notification.Version, &notification.Notification, &notification.SHA256)
	if err != nil || verifyCompositionNotification(notification, expectedNotification) != nil {
		return nil, compositionUnavailable()
	}
	n, err := decodeCompositionNotification(expectedNotification)
	if err != nil {
		return nil, err
	}
	expectedReceipt := domain.SupersessionTemporalReceipt{Version: 1, Supersession: command.Receipt,
		Temporal: domain.TemporalReceipt{TimelineID: after.TimelineID, Revision: after.Revision, RecordedAt: time.UnixMicro(command.Recorded).UTC()}}
	rawReceipt, err := json.Marshal(expectedReceipt)
	if err != nil || retained != expectedReceipt || parent.Receipt != string(rawReceipt) {
		return nil, compositionUnavailable()
	}
	expectedParent := compositionParentRow{identity.binding, 1, identity.principal, stored.OperationID, after.TimelineID,
		before.Revision, after.Revision, stored.Temporal.TargetSegmentID, command.Recorded, n.OuterFingerprint,
		n.SupersessionFingerprint, n.TemporalFingerprint, n.CaptureSHA256, expectedNotification.SHA256,
		parent.Request, parent.Selector, string(rawReceipt), "old", "new"}
	if parent != expectedParent {
		return nil, compositionUnavailable()
	}
	for i, role := range n.Roles {
		if role != roles[i] {
			return nil, compositionUnavailable()
		}
	}
	// Input reuse is classified only after every actual stored binding is intact.
	if principal != identity.principal || fp != storedFP || ssFP != storedSSFP || tFP != storedTFP {
		return nil, domain.Fail("conflict", "composition command identity differs")
	}
	return &compositionVerifiedRetry{preparation: p, authority: a, retained: expectedReceipt}, nil
}

func (r *compositionVerifiedRetry) finish(admit scopepolicy.Admission) (domain.SupersessionTemporalReceipt, error) {
	var zero domain.SupersessionTemporalReceipt
	if r == nil || r.preparation == nil {
		return zero, compositionUnavailable()
	}
	p := r.preparation
	if p.failure != nil {
		return zero, p.failure
	}
	if err := p.clocks(); err != nil {
		return zero, p.refuse(err)
	}
	index := slices.IndexFunc(p.verifiedRetries, func(s compositionVerifiedRetrySeal) bool { return s.owner == r })
	if index < 0 {
		return zero, p.refuse(compositionUnavailable())
	}
	seal := &p.verifiedRetries[index]
	if seal.authority != r.authority || seal.retained != r.retained || seal.started ||
		r.authority == nil || r.authority.preparation != p || !slices.Equal(seal.issued, p.issued) {
		return zero, p.refuse(compositionUnavailable())
	}
	if err := r.authority.check(); err != nil {
		return zero, err
	}
	seal.started = true
	ack, err := newCompositionRetryAcknowledgement(p, r.authority.guard, seal.retained)
	if err != nil {
		return zero, p.refuse(err)
	}
	return ack.finish(admit)
}
