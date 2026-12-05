package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	compositionMinMicros int64 = -62135596800000000
	compositionMaxMicros int64 = 253402300799999999
)

// Reader keys identify the caller's actual immutable metadata. They never mint
// writer preparation, admission or a policy decision.
type compositionSupersessionKey struct{ principal, commandID string }
type compositionFrameKey struct {
	timelineID string
	revision   int
}
type compositionBindingMetadata struct{ notification compositionNotification }

// An immutable frame has at most two bindings: its result origin and the
// next revision using it as a before frame. Reject overflow before following
// any binding. Close the cursor
// before further queries, including on single-connection SQLite stores.
func compositionReaderBindings(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, compositionUnavailable()
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || domain.ValidateID(id) != nil || len(ids) >= 2 {
			return nil, compositionUnavailable()
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, compositionUnavailable()
	}
	return ids, nil
}

func compositionVerifySupersessionMetadata(ctx context.Context, tx *sql.Tx, key compositionSupersessionKey) (result compositionBindingMetadata, managed bool, retErr error) {
	defer func() {
		if err := ctx.Err(); err != nil {
			result, retErr = compositionBindingMetadata{}, err
		}
	}()
	if tx == nil || !scopepolicy.Text(key.principal) || domain.ValidateID(key.commandID) != nil {
		return result, false, compositionUnavailable()
	}
	var marker sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT composition_binding_id FROM supersession_commands WHERE principal=? AND command_id=?`, key.principal, key.commandID).Scan(&marker)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, false, compositionUnavailable()
	}
	ids, err := compositionReaderBindings(ctx, tx, `SELECT binding_id FROM (
 SELECT binding_id FROM supersession_temporal_compositions WHERE principal=? AND operation_id=?
 UNION SELECT binding_id FROM supersession_temporal_notifications WHERE json_extract(notification,'$.principal')=? AND json_extract(notification,'$.operation_id')=?
 UNION SELECT r.binding_id FROM supersession_temporal_roles r JOIN supersession_participant_events e ON e.event_id=r.event_id WHERE e.principal=? AND e.command_id=?
 ) LIMIT 3`, key.principal, key.commandID, key.principal, key.commandID, key.principal, key.commandID)
	if err != nil {
		return result, marker.Valid, err
	}
	if marker.Valid {
		if domain.ValidateID(marker.String) != nil {
			return result, true, compositionUnavailable()
		}
		if !slices.Contains(ids, marker.String) {
			ids = append(ids, marker.String)
		}
	}
	if len(ids) == 0 {
		return result, false, nil
	}
	// One supersession child belongs to exactly one joint parent.
	if len(ids) != 1 {
		return result, true, compositionUnavailable()
	}
	result, err = compositionReaderBinding(ctx, tx, ids[0], map[string]bool{})
	if err != nil || !marker.Valid || marker.String != ids[0] || result.notification.Principal != key.principal || result.notification.OperationID != key.commandID {
		return compositionBindingMetadata{}, true, compositionUnavailable()
	}
	return result, true, nil
}

func compositionVerifyFrameMetadata(ctx context.Context, tx *sql.Tx, key compositionFrameKey) (result compositionBindingMetadata, managed bool, retErr error) {
	defer func() {
		if err := ctx.Err(); err != nil {
			result, retErr = compositionBindingMetadata{}, err
		}
	}()
	if tx == nil || domain.ValidateID(key.timelineID) != nil || key.revision < 1 || key.revision > domain.MaxTemporalRevisions {
		return result, false, compositionUnavailable()
	}
	var marker sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT composition_binding_id FROM temporal_frames WHERE timeline_id=? AND revision=?`, key.timelineID, key.revision).Scan(&marker)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, false, compositionUnavailable()
	}
	ids, err := compositionReaderBindings(ctx, tx, `SELECT binding_id FROM (
 SELECT binding_id FROM supersession_temporal_compositions WHERE timeline_id=? AND (before_revision=? OR result_revision=?)
 UNION SELECT binding_id FROM supersession_temporal_notifications WHERE
 (json_extract(notification,'$.before_frame.timeline_id')=? AND json_extract(notification,'$.before_frame.revision')=?) OR
 (json_extract(notification,'$.result_frame.timeline_id')=? AND json_extract(notification,'$.result_frame.revision')=?)
 ) LIMIT 3`, key.timelineID, key.revision, key.revision, key.timelineID, key.revision, key.timelineID, key.revision)
	if err != nil {
		return result, marker.Valid, err
	}
	if marker.Valid {
		if domain.ValidateID(marker.String) != nil {
			return result, true, compositionUnavailable()
		}
		if !slices.Contains(ids, marker.String) {
			ids = append(ids, marker.String)
		}
	}
	if len(ids) == 0 {
		return result, false, nil
	}
	if !found || len(ids) > 2 {
		return result, true, compositionUnavailable()
	}
	managed = marker.Valid
	for _, id := range ids {
		binding, err := compositionReaderBinding(ctx, tx, id, map[string]bool{})
		if err != nil {
			return compositionBindingMetadata{}, true, err
		}
		n := binding.notification
		before := n.BeforeFrame.TimelineID == key.timelineID && n.BeforeFrame.Revision == key.revision
		after := n.ResultFrame.TimelineID == key.timelineID && n.ResultFrame.Revision == key.revision
		if !before && !after || after && (!marker.Valid || marker.String != id) {
			return compositionBindingMetadata{}, true, compositionUnavailable()
		}
		if after {
			result, managed = binding, true
		}
	}
	// A valid ordinary frame can later be sealed as a joint operation's before
	// frame. That reference is verified above but does not change its origin.
	return result, managed, nil
}

func compositionVerifyTemporalCommandMetadata(ctx context.Context, tx *sql.Tx, timelineID, commandID string) (result compositionBindingMetadata, managed bool, retErr error) {
	defer func() {
		if err := ctx.Err(); err != nil {
			result, retErr = compositionBindingMetadata{}, err
		}
	}()
	if tx == nil || domain.ValidateID(timelineID) != nil || domain.ValidateID(commandID) != nil {
		return result, false, compositionUnavailable()
	}
	var revision int
	err := tx.QueryRowContext(ctx, `SELECT revision FROM temporal_frames WHERE timeline_id=? AND command_id=?`, timelineID, commandID).Scan(&revision)
	if err == nil {
		return compositionVerifyFrameMetadata(ctx, tx, compositionFrameKey{timelineID, revision})
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return result, false, compositionUnavailable()
	}
	ids, err := compositionReaderBindings(ctx, tx, `SELECT binding_id FROM (
 SELECT binding_id FROM supersession_temporal_compositions WHERE timeline_id=? AND operation_id=?
 UNION SELECT binding_id FROM supersession_temporal_notifications WHERE json_extract(notification,'$.result_frame.timeline_id')=? AND json_extract(notification,'$.result_frame.command_id')=?
 ) LIMIT 3`, timelineID, commandID, timelineID, commandID)
	if err != nil {
		return result, false, err
	}
	if len(ids) != 0 {
		return result, true, compositionUnavailable()
	}
	return result, false, nil
}

// Every field loaded here is private identity metadata. In particular, the
// parent/child requests and event, Atom and Assertion content are never selected.
func compositionReaderBinding(ctx context.Context, tx *sql.Tx, id string, visiting map[string]bool) (compositionBindingMetadata, error) {
	var empty compositionBindingMetadata
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	if domain.ValidateID(id) != nil || visiting[id] || len(visiting) >= domain.MaxTemporalRevisions {
		return empty, compositionUnavailable()
	}
	visiting[id] = true
	defer delete(visiting, id)
	var p compositionParentRow
	err := tx.QueryRowContext(ctx, `SELECT binding_id,version,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id,recorded_at,outer_fingerprint,supersession_fingerprint,temporal_fingerprint,capture_sha256,notification_sha256,selector,receipt,old_role,new_role FROM supersession_temporal_compositions WHERE binding_id=?`, id).
		Scan(&p.BindingID, &p.Version, &p.Principal, &p.OperationID, &p.TimelineID, &p.BeforeRevision, &p.ResultRevision, &p.TargetSegmentID, &p.RecordedAt, &p.OuterFingerprint, &p.SupersessionFingerprint, &p.TemporalFingerprint, &p.CaptureSHA256, &p.NotificationSHA256, &p.Selector, &p.Receipt, &p.OldRole, &p.NewRole)
	if err != nil {
		return empty, compositionUnavailable()
	}
	var row compositionNotificationRow
	if tx.QueryRowContext(ctx, `SELECT binding_id,version,notification,notification_sha256 FROM supersession_temporal_notifications WHERE binding_id=?`, id).Scan(&row.BindingID, &row.Version, &row.Notification, &row.SHA256) != nil {
		return empty, compositionUnavailable()
	}
	n, err := decodeCompositionNotification(row)
	if err != nil {
		return empty, err
	}
	var selector scopepolicy.Selector
	var receipt domain.SupersessionTemporalReceipt
	if len(p.Selector) > domain.MaxContentBytes || len(p.Receipt) > domain.MaxContentBytes || compositionDecodeCanonical(p.Selector, &selector) != nil || compositionDecodeCanonical(p.Receipt, &receipt) != nil {
		return empty, compositionUnavailable()
	}
	if p.BindingID != n.BindingID || p.Version != n.Version || p.Principal != n.Principal || p.OperationID != n.OperationID || p.TimelineID != n.ResultFrame.TimelineID || p.BeforeRevision != n.BeforeFrame.Revision || p.ResultRevision != n.ResultFrame.Revision || p.TargetSegmentID != n.ResultFrame.TargetSegmentID || p.RecordedAt != n.RecordedAt || p.OuterFingerprint != n.OuterFingerprint || p.SupersessionFingerprint != n.SupersessionFingerprint || p.TemporalFingerprint != n.TemporalFingerprint || p.CaptureSHA256 != n.CaptureSHA256 || p.NotificationSHA256 != row.SHA256 || p.OldRole != "old" || p.NewRole != "new" || !reflect.DeepEqual(&selector, n.Selector) || receipt.Version != n.Version || receipt.Supersession != n.Supersession.Receipt || receipt.Temporal.TimelineID != p.TimelineID || receipt.Temporal.Revision != p.ResultRevision || !receipt.Temporal.RecordedAt.Equal(time.UnixMicro(p.RecordedAt)) {
		return empty, compositionUnavailable()
	}
	command, err := readSupersessionMetadata(tx.QueryRowContext(ctx, `SELECT `+supersessionMetadataColumns+` FROM supersession_commands WHERE principal=? AND command_id=?`, p.Principal, p.OperationID))
	if err != nil || command.Receipt != n.Supersession.Receipt || command.OldEvent != n.Supersession.OldEvent || command.NewEvent != n.Supersession.NewEvent || command.EdgeEvent != n.Supersession.RelationEvent || command.Recorded != n.RecordedAt || command.Sequence != n.Supersession.ChangeSequence {
		return empty, compositionUnavailable()
	}
	var marker sql.NullString
	var fingerprint string
	if tx.QueryRowContext(ctx, `SELECT composition_binding_id,fingerprint FROM supersession_commands WHERE principal=? AND command_id=?`, p.Principal, p.OperationID).Scan(&marker, &fingerprint) != nil || !marker.Valid || marker.String != id || fingerprint != n.SupersessionFingerprint {
		return empty, compositionUnavailable()
	}
	var children, frames int
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM supersession_commands WHERE composition_binding_id=?),(SELECT count(*) FROM temporal_frames WHERE composition_binding_id=?)`, id, id).Scan(&children, &frames) != nil || children != 1 || frames != 1 {
		return empty, compositionUnavailable()
	}
	var guardRaw string
	var guard scopepolicy.Guard
	if tx.QueryRowContext(ctx, `SELECT guard FROM object_guards WHERE atom_id=?`, command.Receipt.RelationID).Scan(&guardRaw) != nil || len(guardRaw) > domain.MaxContentBytes || json.Unmarshal([]byte(guardRaw), &guard) != nil {
		return empty, compositionUnavailable()
	}
	// This snapshot supplies only integrity input for verifySupersession. It is
	// never resolved, returned or used to confer access to another namespace.
	if verifySupersession(ctx, tx, scopepolicy.Snapshot{Objects: map[string]scopepolicy.Object{command.Receipt.RelationID: {Guard: guard}}}, command) != nil {
		return empty, compositionUnavailable()
	}
	capture, err := loadSupersessionCapturePrepared(ctx, tx, nil, command)
	if err != nil {
		return empty, compositionUnavailable()
	}
	raw, err := json.Marshal(capture)
	if err != nil || supersessionCaptureDigest(raw) != n.CaptureSHA256 {
		return empty, compositionUnavailable()
	}
	roles, err := tx.QueryContext(ctx, `SELECT role,atom_id,before_revision,result_revision,event_id,assertion_id,assertion_version,evidence_id FROM supersession_temporal_roles WHERE binding_id=? ORDER BY role LIMIT 3`, id)
	if err != nil {
		return empty, compositionUnavailable()
	}
	var actualRoles []compositionNotificationRole
	for roles.Next() {
		var role compositionNotificationRole
		if roles.Scan(&role.Role, &role.AtomID, &role.BeforeRevision, &role.ResultRevision, &role.EventID, &role.AssertionID, &role.AssertionVersion, &role.EvidenceID) != nil {
			roles.Close()
			return empty, compositionUnavailable()
		}
		actualRoles = append(actualRoles, role)
	}
	err = roles.Err()
	roles.Close()
	// Alphabetical SQL order is new,old; notification order is old,new.
	if err != nil || len(actualRoles) != 2 || actualRoles[0] != n.Roles[1] || actualRoles[1] != n.Roles[0] {
		return empty, compositionUnavailable()
	}
	for _, role := range n.Roles {
		source, err := temporalLoadSource(ctx, tx, domain.TemporalReference{AssertionID: role.AssertionID, Version: role.AssertionVersion})
		if err != nil || source.EvidenceID != role.EvidenceID {
			return empty, compositionUnavailable()
		}
	}
	for i, expected := range []compositionNotificationFrame{n.BeforeFrame, n.ResultFrame} {
		actual, marker, err := compositionReaderFrame(ctx, tx, expected.TimelineID, expected.Revision)
		if err != nil || !reflect.DeepEqual(actual, expected) || i == 1 && (!marker.Valid || marker.String != id) {
			return empty, compositionUnavailable()
		}
		if i == 0 {
			origins, err := compositionReaderBindings(ctx, tx, `SELECT binding_id FROM (
 SELECT binding_id FROM supersession_temporal_compositions WHERE timeline_id=? AND result_revision=?
 UNION SELECT binding_id FROM supersession_temporal_notifications WHERE json_extract(notification,'$.result_frame.timeline_id')=? AND json_extract(notification,'$.result_frame.revision')=?
 ) LIMIT 3`, expected.TimelineID, expected.Revision, expected.TimelineID, expected.Revision)
			if err != nil || len(origins) > 1 || marker.Valid && (len(origins) != 1 || origins[0] != marker.String) || !marker.Valid && len(origins) != 0 {
				return empty, compositionUnavailable()
			}
			if marker.Valid {
				previous, err := compositionReaderBinding(ctx, tx, marker.String, visiting)
				if err != nil || previous.notification.ResultFrame.TimelineID != expected.TimelineID || previous.notification.ResultFrame.Revision != expected.Revision {
					return empty, compositionUnavailable()
				}
			}
		}
	}
	return compositionBindingMetadata{notification: n}, nil
}

func compositionReaderFrame(ctx context.Context, tx *sql.Tx, timeline string, revision int) (compositionNotificationFrame, sql.NullString, error) {
	f := compositionNotificationFrame{TimelineID: timeline, Revision: revision}
	var marker, target sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT command_id,principal,fingerprint,change_kind,arrival,target_segment_id,recorded_at,composition_binding_id FROM temporal_frames WHERE timeline_id=? AND revision=?`, timeline, revision).Scan(&f.CommandID, &f.Principal, &f.Fingerprint, &f.ChangeKind, &f.Arrival, &target, &f.RecordedAt, &marker)
	if err != nil || (f.ChangeKind == "correction" || f.ChangeKind == "world_change") != target.Valid {
		return f, marker, compositionUnavailable()
	}
	f.TargetSegmentID = target.String
	f.Segments, err = temporalSegments(ctx, tx, timeline, revision)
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
	initial, err := temporalLoadSource(ctx, tx, domain.TemporalReference{AssertionID: timeline, Version: 1})
	if err != nil || initial.EvidenceID != root {
		return f, marker, compositionUnavailable()
	}
	for _, segment := range f.Segments {
		source, err := temporalLoadSource(ctx, tx, segment.Source)
		if err != nil || domain.ValidateID(source.EvidenceID) != nil {
			return f, marker, compositionUnavailable()
		}
	}
	return f, marker, nil
}

// Field order and required fields are the private notification-v1 contract.
// These structs confer no authority and must never be used as a policy map.
type compositionNotification struct {
	Version                 int                                 `json:"version"`
	BindingID               string                              `json:"binding_id"`
	Principal               string                              `json:"principal"`
	OperationID             string                              `json:"operation_id"`
	Selector                *scopepolicy.Selector               `json:"selector"`
	OuterFingerprint        string                              `json:"outer_fingerprint"`
	SupersessionFingerprint string                              `json:"supersession_fingerprint"`
	TemporalFingerprint     string                              `json:"temporal_fingerprint"`
	CaptureSHA256           string                              `json:"capture_sha256"`
	RecordedAt              int64                               `json:"recorded_at"`
	ChangeKind              string                              `json:"change_kind"`
	Arrival                 string                              `json:"arrival"`
	Supersession            compositionNotificationSupersession `json:"supersession"`
	Roles                   [2]compositionNotificationRole      `json:"roles"`
	BeforeFrame             compositionNotificationFrame        `json:"before_frame"`
	ResultFrame             compositionNotificationFrame        `json:"result_frame"`
}

type compositionNotificationSupersession struct {
	Receipt        domain.SupersessionReceipt `json:"receipt"`
	OldEvent       string                     `json:"old_event"`
	NewEvent       string                     `json:"new_event"`
	RelationEvent  string                     `json:"relation_event"`
	ChangeSequence int64                      `json:"change_sequence"`
}

type compositionNotificationRole struct {
	Role             string `json:"role"`
	AtomID           string `json:"atom_id"`
	BeforeRevision   int64  `json:"before_revision"`
	ResultRevision   int64  `json:"result_revision"`
	EventID          string `json:"event_id"`
	AssertionID      string `json:"assertion_id"`
	AssertionVersion int    `json:"assertion_version"`
	EvidenceID       string `json:"evidence_id"`
}

type compositionNotificationFrame struct {
	TimelineID      string                   `json:"timeline_id"`
	Revision        int                      `json:"revision"`
	CommandID       string                   `json:"command_id"`
	Principal       string                   `json:"principal"`
	Fingerprint     string                   `json:"fingerprint"`
	ChangeKind      string                   `json:"change_kind"`
	Arrival         string                   `json:"arrival"`
	TargetSegmentID string                   `json:"target_segment_id"`
	RecordedAt      int64                    `json:"recorded_at"`
	Segments        []domain.TemporalSegment `json:"segments"`
}

// Notification is the exact TEXT value persisted by migration025, not a digest
// substitute. Both this complete row and its object have independent byte caps.
type compositionNotificationRow struct {
	BindingID    string `json:"binding_id"`
	Version      int    `json:"version"`
	Notification string `json:"notification"`
	SHA256       string `json:"notification_sha256"`
}

// Every source is supplied from already authorized, fenced actual metadata.
// Notification construction is pure; its builders cannot admit, arm or persist.
type compositionNotificationInputs struct {
	BindingID   string
	Principal   string
	Selector    *scopepolicy.Selector
	Request     domain.SupersessionTemporalCommand
	Command     supersessionCommand
	Capture     *supersessionCapture
	RoleSources [2]temporalSource
	BeforeFrame compositionNotificationFrame
	ResultFrame compositionNotificationFrame
}

func compositionUnavailable() error {
	return domain.Fail("policy_unavailable", "supersession temporal composition is unavailable")
}

type compositionRetryState uint8

const (
	compositionRetryFresh compositionRetryState = iota + 1
	compositionRetryOrdinaryCollision
	compositionRetryManaged
	compositionRetryBrokenManaged
)

// Discovery records contain only typed identities, revisions and origin links.
// They do not carry a receipt, request, fingerprint or an authority witness.
type compositionParentIdentity struct {
	binding, principal, operation, timeline, target string
	before, result                                  int
	roles                                           []compositionNotificationRole
}

type compositionSupersessionIdentity struct {
	principal, command, oldID, newID, relationID string
	oldRevision, newRevision                     int64
	binding                                      sql.NullString
}

type compositionFrameIdentity struct {
	timeline, command, principal, root string
	revision                           int
	binding                            sql.NullString
	sources                            []domain.TemporalSegment
}

type compositionRetryProbe struct {
	origin        *compositionProbeOrigin
	state         compositionRetryState
	parents       []compositionParentIdentity
	supersessions []compositionSupersessionIdentity
	frames        []compositionFrameIdentity
	beforeFrames  []compositionFrameIdentity
}

func compositionParentIdentityPrepared(p *compositionPreparation, principal, operation, binding string) (row compositionParentIdentity, found bool, retErr error) {
	query := `SELECT binding_id,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id
FROM supersession_temporal_compositions WHERE principal=? AND operation_id=?`
	args := []any{principal, operation}
	if binding != "" {
		query = `SELECT binding_id,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id
FROM supersession_temporal_compositions WHERE binding_id=?`
		args = []any{binding}
	}
	err := compositionQueryRow(p.ctx, p.tx, p, query, args...).Scan(&row.binding, &row.principal, &row.operation,
		&row.timeline, &row.before, &row.result, &row.target)
	if errors.Is(err, sql.ErrNoRows) {
		return compositionParentIdentity{}, false, nil
	}
	if err != nil {
		return compositionParentIdentity{}, false, err
	}
	return row, true, nil
}

func compositionSupersessionIdentityPrepared(p *compositionPreparation, principal, command string) (row compositionSupersessionIdentity, found bool, retErr error) {
	err := compositionQueryRow(p.ctx, p.tx, p, `SELECT principal,command_id,old_id,new_id,relation_id,old_revision,new_revision,composition_binding_id
FROM supersession_commands WHERE principal=? AND command_id=?`, principal, command).
		Scan(&row.principal, &row.command, &row.oldID, &row.newID, &row.relationID, &row.oldRevision, &row.newRevision, &row.binding)
	if errors.Is(err, sql.ErrNoRows) {
		return compositionSupersessionIdentity{}, false, nil
	}
	if err != nil {
		return compositionSupersessionIdentity{}, false, err
	}
	return row, true, nil
}

func compositionFrameIdentityPrepared(p *compositionPreparation, timeline, command string, revision int) (row compositionFrameIdentity, found bool, retErr error) {
	query := `SELECT timeline_id,command_id,principal,revision,composition_binding_id FROM temporal_frames WHERE timeline_id=? AND command_id=?`
	args := []any{timeline, command}
	if revision > 0 {
		query = `SELECT timeline_id,command_id,principal,revision,composition_binding_id FROM temporal_frames WHERE timeline_id=? AND revision=?`
		args = []any{timeline, revision}
	}
	// The unique temporal command key has no principal: preserve foreign collisions.
	err := compositionQueryRow(p.ctx, p.tx, p, query, args...).Scan(&row.timeline, &row.command, &row.principal, &row.revision, &row.binding)
	if errors.Is(err, sql.ErrNoRows) {
		return compositionFrameIdentity{}, false, nil
	}
	if err != nil {
		return compositionFrameIdentity{}, false, err
	}
	return row, true, nil
}

func compositionFrameSourcesIdentityPrepared(p *compositionPreparation, frame compositionFrameIdentity) (result compositionFrameIdentity, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = compositionFrameIdentity{}, p.refuse(retErr)
		}
	}()
	if domain.ValidateID(frame.timeline) != nil || frame.revision < 1 || frame.revision > domain.MaxTemporalRevisions {
		return compositionFrameIdentity{}, compositionUnavailable()
	}
	if err := compositionQueryRow(p.ctx, p.tx, p, `SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?`, frame.timeline).Scan(&frame.root); err != nil {
		return compositionFrameIdentity{}, err
	}
	rows, err := compositionQueryRows(p.ctx, p.tx, p, `SELECT ordinal,segment_id,assertion_id,assertion_version
FROM temporal_segments WHERE timeline_id=? AND revision=? ORDER BY ordinal LIMIT 65`, frame.timeline, frame.revision)
	if err != nil {
		return compositionFrameIdentity{}, err
	}
	defer rows.Close()
	frame.sources = nil
	for rows.Next() {
		var ordinal int
		var segment domain.TemporalSegment
		if err := rows.Scan(&ordinal, &segment.ID, &segment.Source.AssertionID, &segment.Source.Version); err != nil {
			return compositionFrameIdentity{}, err
		}
		if ordinal != len(frame.sources) || ordinal >= 64 || domain.ValidateID(segment.ID) != nil ||
			domain.ValidateID(segment.Source.AssertionID) != nil || segment.Source.Version < 1 || segment.Source.Version > 1024 {
			return compositionFrameIdentity{}, compositionUnavailable()
		}
		frame.sources = append(frame.sources, segment)
	}
	if err := rows.Err(); err != nil {
		return compositionFrameIdentity{}, err
	}
	if len(frame.sources) == 0 || domain.ValidateID(frame.root) != nil {
		return compositionFrameIdentity{}, compositionUnavailable()
	}
	return frame, nil
}

func compositionRolesIdentityPrepared(p *compositionPreparation, binding string) (result []compositionNotificationRole, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = nil, p.refuse(retErr)
		}
	}()
	rows, err := compositionQueryRows(p.ctx, p.tx, p, `SELECT role,atom_id,before_revision,result_revision,event_id,assertion_id,assertion_version,evidence_id
FROM supersession_temporal_roles WHERE binding_id=? ORDER BY CASE role WHEN 'old' THEN 0 ELSE 1 END LIMIT 3`, binding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var role compositionNotificationRole
		if err := rows.Scan(&role.Role, &role.AtomID, &role.BeforeRevision, &role.ResultRevision, &role.EventID, &role.AssertionID, &role.AssertionVersion, &role.EvidenceID); err != nil {
			return nil, err
		}
		result = append(result, role)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Probe only after requested authority. All discovered identities still require
// current stored authority before disclosing a conflict or reading any payload.
// No discovery result permits fresh fallback after a parent or child was found.
func (s *Store) probeCompositionRetry(p *compositionPreparation, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand, authority compositionRequestedAuthority) (result compositionRetryProbe, retErr error) {
	if p == nil {
		return compositionRetryProbe{}, compositionUnavailable()
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = compositionRetryProbe{}, p.refuse(retErr)
		} else {
			// Only the actual SQL probe mints this origin, before returning aliases.
			result.origin = &compositionProbeOrigin{requested: authority.origin, metadata: cloneCompositionProbe(result)}
			p.probeOrigins = append(p.probeOrigins, result.origin)
		}
	}()
	if err := p.checkUnarmed(); err != nil {
		return compositionRetryProbe{}, err
	}
	if s == nil || p.store != s || authority.owner != p || authority.tx != p.tx {
		return compositionRetryProbe{}, compositionUnavailable()
	}
	fp, ssFP, tFP, err := compositionRequestFingerprints(principal, selector, request)
	if err != nil || !compositionRequestedOriginMatches(p, authority, fp, ssFP, tFP) {
		return compositionRetryProbe{}, compositionUnavailable()
	}
	parent, foundParent, err := compositionParentIdentityPrepared(p, principal, request.OperationID, "")
	if err != nil {
		return compositionRetryProbe{}, err
	}
	ss, foundSS, err := compositionSupersessionIdentityPrepared(p, principal, request.OperationID)
	if err != nil {
		return compositionRetryProbe{}, err
	}
	frame, foundFrame, err := compositionFrameIdentityPrepared(p, request.Temporal.TimelineID, request.OperationID, 0)
	if err != nil {
		return compositionRetryProbe{}, err
	}
	result.state = compositionRetryFresh
	if !foundParent && !foundSS && !foundFrame {
		return result, nil
	}
	result.state = compositionRetryOrdinaryCollision
	if foundParent {
		result.parents = append(result.parents, parent)
	}
	if foundSS {
		result.supersessions = append(result.supersessions, ss)
	}
	if foundFrame {
		result.frames = append(result.frames, frame)
	}
	// Only these two independently discovered markers can introduce parents.
	// Never follow an unbounded chain of inconsistent managed references.
	for _, marker := range []sql.NullString{ss.binding, frame.binding} {
		if !marker.Valid {
			continue
		}
		result.state = compositionRetryBrokenManaged
		if domain.ValidateID(marker.String) != nil {
			return compositionRetryProbe{}, compositionUnavailable()
		}
		if slices.ContainsFunc(result.parents, func(v compositionParentIdentity) bool { return v.binding == marker.String }) {
			continue
		}
		v, found, err := compositionParentIdentityPrepared(p, "", "", marker.String)
		if err != nil {
			return compositionRetryProbe{}, err
		}
		if found {
			result.parents = append(result.parents, v)
		}
	}
	for i := range result.parents {
		v := &result.parents[i]
		result.state = compositionRetryBrokenManaged
		if domain.ValidateID(v.binding) != nil || domain.ValidateID(v.timeline) != nil || domain.ValidateID(v.operation) != nil ||
			domain.ValidateID(v.target) != nil || v.before < 1 || v.result != v.before+1 || v.result > domain.MaxTemporalRevisions {
			return compositionRetryProbe{}, compositionUnavailable()
		}
		if !slices.ContainsFunc(result.supersessions, func(c compositionSupersessionIdentity) bool {
			return c.principal == v.principal && c.command == v.operation
		}) {
			c, found, err := compositionSupersessionIdentityPrepared(p, v.principal, v.operation)
			if err != nil {
				return compositionRetryProbe{}, err
			}
			if found {
				result.supersessions = append(result.supersessions, c)
			}
		}
		if !slices.ContainsFunc(result.frames, func(f compositionFrameIdentity) bool { return f.timeline == v.timeline && f.revision == v.result }) {
			f, found, err := compositionFrameIdentityPrepared(p, v.timeline, "", v.result)
			if err != nil {
				return compositionRetryProbe{}, err
			}
			if found {
				result.frames = append(result.frames, f)
			}
		}
		roles, err := compositionRolesIdentityPrepared(p, v.binding)
		if err != nil {
			return compositionRetryProbe{}, err
		}
		v.roles = roles
		f, found, err := compositionFrameIdentityPrepared(p, v.timeline, "", v.before)
		if err != nil {
			return compositionRetryProbe{}, err
		}
		if found {
			result.beforeFrames = append(result.beforeFrames, f)
		}
	}
	for i, frame := range result.frames {
		v, err := compositionFrameSourcesIdentityPrepared(p, frame)
		if err != nil {
			return compositionRetryProbe{}, err
		}
		result.frames[i] = v
	}
	for i, frame := range result.beforeFrames {
		v, err := compositionFrameSourcesIdentityPrepared(p, frame)
		if err != nil {
			return compositionRetryProbe{}, err
		}
		result.beforeFrames[i] = v
	}
	if len(result.parents) == 1 && len(result.supersessions) == 1 && len(result.frames) == 1 && len(result.beforeFrames) == 1 {
		v, c, f, b := result.parents[0], result.supersessions[0], result.frames[0], result.beforeFrames[0]
		if c.binding.Valid && f.binding.Valid && c.binding.String == v.binding && f.binding.String == v.binding &&
			c.principal == v.principal && c.command == v.operation && f.principal == v.principal && f.command == v.operation &&
			f.timeline == v.timeline && f.revision == v.result && b.timeline == v.timeline && b.revision == v.before &&
			len(v.roles) == 2 && v.roles[0].Role == "old" && v.roles[1].Role == "new" {
			result.state = compositionRetryManaged
		}
	}
	return result, nil
}

// Load the complete actual frame after the caller has authorized this timeline
// and every exact source. An issued namespace alone is not that read witness.
// This helper never substitutes current heads, admits, arms or performs DML.
func compositionLoadFramePrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, timeline string, revision int) (frame compositionNotificationFrame, retErr error) {
	if p == nil {
		return compositionNotificationFrame{}, compositionUnavailable()
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			frame, retErr = compositionNotificationFrame{}, err
		}
	}()
	if err := p.checkUnarmed(); err != nil {
		return compositionNotificationFrame{}, err
	}
	var temporalIssued bool
	for _, decision := range p.issued {
		temporalIssued = temporalIssued || decision.namespace == compositionTemporal
	}
	if !temporalIssued || domain.ValidateID(timeline) != nil || revision < 1 || revision > domain.MaxTemporalRevisions {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	frame.TimelineID, frame.Revision = timeline, revision
	var target sql.NullString
	if err := compositionQueryRow(ctx, tx, p, `SELECT command_id,principal,fingerprint,change_kind,arrival,target_segment_id,recorded_at
FROM temporal_frames WHERE timeline_id=? AND revision=?`, timeline, revision).
		Scan(&frame.CommandID, &frame.Principal, &frame.Fingerprint, &frame.ChangeKind, &frame.Arrival, &target, &frame.RecordedAt); err != nil {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	// Preserve SQL NULL identity instead of accepting a non-NULL empty target.
	targeted := frame.ChangeKind == "correction" || frame.ChangeKind == "world_change"
	if targeted != target.Valid {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	frame.TargetSegmentID = target.String
	segments, err := temporalSegmentsPrepared(ctx, tx, p, timeline, revision)
	if err != nil {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	frame.Segments = segments
	if validateCompositionFrame(frame) != nil {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	return frame, nil
}

func compositionDigestValid(v string) bool {
	raw, err := hex.DecodeString(v)
	return err == nil && len(raw) == 32 && v == strings.ToLower(v)
}

func compositionMicrosValid(v int64) bool {
	return v >= compositionMinMicros && v <= compositionMaxMicros
}

func compositionTimeValid(v *time.Time) bool {
	return v == nil || v.Location() == time.UTC && v.Year() >= 1 && v.Year() <= 9999 && v.Nanosecond()%1000 == 0
}

func compositionSelectorValid(v *scopepolicy.Selector) bool {
	if v == nil || !scopepolicy.ScopeID(v.CurrentProject) || !strings.HasPrefix(v.CurrentProject, "project:") ||
		!scopepolicy.Text(v.Consumer) || v.TaskID != "" && !scopepolicy.Text(v.TaskID) ||
		v.SessionID != "" && !scopepolicy.Text(v.SessionID) || len(v.RelatedScopes) > scopepolicy.MaxEntries {
		return false
	}
	for i, scope := range v.RelatedScopes {
		if !scopepolicy.ScopeID(scope) || strings.HasPrefix(scope, "user:") || scope == v.CurrentProject ||
			i > 0 && v.RelatedScopes[i-1] >= scope {
			return false
		}
	}
	return true
}

func compositionRequestFingerprints(principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand) (outer, supersession, temporal string, err error) {
	if !scopepolicy.Text(principal) || len(principal) > 256 || !compositionSelectorValid(selector) {
		return "", "", "", compositionUnavailable()
	}
	normalized, err := domain.NormalizeSupersessionTemporal(request)
	if err != nil {
		return "", "", "", compositionUnavailable()
	}
	raw, err := json.Marshal(request)
	canonical, canonicalErr := json.Marshal(normalized)
	if err != nil || canonicalErr != nil || !bytes.Equal(raw, canonical) {
		return "", "", "", compositionUnavailable()
	}
	outerRaw, err := json.Marshal(struct {
		Principal    string                           `json:"principal"`
		Selector     *scopepolicy.Selector            `json:"selector"`
		Version      int                              `json:"version"`
		OperationID  string                           `json:"operation_id"`
		Supersession domain.SupersessionCommand       `json:"supersession"`
		Temporal     domain.TemporalRevision          `json:"temporal"`
		Roles        domain.SupersessionTemporalRoles `json:"roles"`
	}{principal, selector, request.Version, request.OperationID, request.Supersession, request.Temporal, request.Roles})
	if err != nil {
		return "", "", "", compositionUnavailable()
	}
	child, _ := json.Marshal(request.Supersession)
	// The ordinary temporal fingerprint intentionally retains capitalized fields.
	return supersessionCaptureDigest(outerRaw), supersessionCaptureDigest(child), temporalFingerprint(struct {
		Principal string
		Selector  scopepolicy.Selector
		Request   domain.TemporalRevision
	}{principal, *selector, request.Temporal}), nil
}

func validateCompositionFrame(f compositionNotificationFrame) error {
	if domain.ValidateID(f.TimelineID) != nil || domain.ValidateID(f.CommandID) != nil ||
		f.Revision < 1 || f.Revision > domain.MaxTemporalRevisions || !scopepolicy.Text(f.Principal) || len(f.Principal) > 256 ||
		!compositionDigestValid(f.Fingerprint) || !compositionMicrosValid(f.RecordedAt) ||
		!slices.Contains([]string{"initial", "correction", "world_change", "addition"}, f.ChangeKind) ||
		!slices.Contains([]string{"unspecified", "late"}, f.Arrival) ||
		(f.ChangeKind == "initial") != (f.Revision == 1) || f.ChangeKind == "addition" && f.Arrival != "late" ||
		len(f.Segments) < 1 || len(f.Segments) > domain.MaxTemporalSegments {
		return compositionUnavailable()
	}
	targeted := f.ChangeKind == "correction" || f.ChangeKind == "world_change"
	if targeted && domain.ValidateID(f.TargetSegmentID) != nil || !targeted && f.TargetSegmentID != "" {
		return compositionUnavailable()
	}
	ids, unknown, commandSegments := map[string]bool{}, 0, 0
	for i, segment := range f.Segments {
		if domain.ValidateID(segment.ID) != nil || ids[segment.ID] || domain.ValidateID(segment.Source.AssertionID) != nil ||
			segment.Source.Version < 1 || segment.Source.Version > domain.MaxTemporalRevisions ||
			!compositionTimeValid(segment.ValidFrom) || !compositionTimeValid(segment.ValidUntil) || !compositionTimeValid(segment.ReviewDue) ||
			segment.ValidFrom != nil && segment.ValidUntil != nil && !segment.ValidFrom.Before(*segment.ValidUntil) {
			return compositionUnavailable()
		}
		ids[segment.ID] = true
		if segment.ID == f.CommandID {
			commandSegments++
		}
		if segment.ValidFrom == nil && segment.ValidUntil == nil {
			unknown++
			continue
		}
		for _, previous := range f.Segments[:i] {
			if previous.ValidFrom == nil && previous.ValidUntil == nil {
				continue
			}
			if (segment.ValidUntil == nil || previous.ValidFrom == nil || previous.ValidFrom.Before(*segment.ValidUntil)) &&
				(previous.ValidUntil == nil || segment.ValidFrom == nil || segment.ValidFrom.Before(*previous.ValidUntil)) {
				return compositionUnavailable()
			}
		}
	}
	if unknown > 1 || commandSegments != 1 || f.ChangeKind == "initial" &&
		(len(f.Segments) != 1 || f.Segments[0].Source.AssertionID != f.TimelineID) {
		return compositionUnavailable()
	}
	return nil
}

func validateCompositionNotification(n compositionNotification) error {
	r, child := n.Roles, n.Supersession
	if n.Version != 1 || domain.ValidateID(n.BindingID) != nil || domain.ValidateID(n.OperationID) != nil ||
		!scopepolicy.Text(n.Principal) || len(n.Principal) > 256 || !compositionSelectorValid(n.Selector) ||
		!compositionMicrosValid(n.RecordedAt) || !slices.Contains([]string{"correction", "world_change"}, n.ChangeKind) ||
		!slices.Contains([]string{"unspecified", "late"}, n.Arrival) || child.Receipt.Version != 1 || child.Receipt.Duplicate ||
		child.Receipt.CommandID != n.OperationID || child.Receipt.OldID == child.Receipt.NewID || child.ChangeSequence < 1 {
		return compositionUnavailable()
	}
	for _, digest := range []string{n.OuterFingerprint, n.SupersessionFingerprint, n.TemporalFingerprint, n.CaptureSHA256} {
		if !compositionDigestValid(digest) {
			return compositionUnavailable()
		}
	}
	seen := map[string]bool{}
	for _, id := range []string{child.Receipt.CorrelationID, child.Receipt.RelationID, child.OldEvent, child.NewEvent, child.RelationEvent} {
		if domain.ValidateID(id) != nil || seen[id] || id == child.Receipt.OldID || id == child.Receipt.NewID {
			return compositionUnavailable()
		}
		seen[id] = true
	}
	for i, role := range r {
		label, atom, revision, event := "old", child.Receipt.OldID, child.Receipt.OldRevision, child.OldEvent
		if i == 1 {
			label, atom, revision, event = "new", child.Receipt.NewID, child.Receipt.NewRevision, child.NewEvent
		}
		if role.Role != label || role.AtomID != atom || domain.ValidateID(role.AtomID) != nil ||
			role.BeforeRevision < 1 || role.BeforeRevision == math.MaxInt64 || role.ResultRevision != role.BeforeRevision+1 ||
			role.ResultRevision != revision || role.EventID != event || domain.ValidateID(role.AssertionID) != nil ||
			role.AssertionVersion < 1 || role.AssertionVersion > domain.MaxTemporalRevisions || domain.ValidateID(role.EvidenceID) != nil {
			return compositionUnavailable()
		}
	}
	if validateCompositionFrame(n.BeforeFrame) != nil || validateCompositionFrame(n.ResultFrame) != nil ||
		n.BeforeFrame.TimelineID != n.ResultFrame.TimelineID || n.BeforeFrame.Revision >= domain.MaxTemporalRevisions ||
		n.ResultFrame.Revision != n.BeforeFrame.Revision+1 || n.BeforeFrame.RecordedAt > n.RecordedAt ||
		n.ResultFrame.RecordedAt != n.RecordedAt || n.ResultFrame.Principal != n.Principal ||
		n.ResultFrame.CommandID != n.OperationID || n.ResultFrame.Fingerprint != n.TemporalFingerprint ||
		n.ResultFrame.ChangeKind != n.ChangeKind || n.ResultFrame.Arrival != n.Arrival {
		return compositionUnavailable()
	}
	target, result := false, false
	for _, segment := range n.BeforeFrame.Segments {
		if segment.ID == n.ResultFrame.TargetSegmentID && segment.Source == (domain.TemporalReference{AssertionID: r[0].AssertionID, Version: r[0].AssertionVersion}) {
			target = true
		}
	}
	for _, segment := range n.ResultFrame.Segments {
		if segment.ID == n.OperationID && segment.Source == (domain.TemporalReference{AssertionID: r[1].AssertionID, Version: r[1].AssertionVersion}) {
			result = true
		}
	}
	if !target || !result {
		return compositionUnavailable()
	}
	return nil
}

func encodeCompositionNotification(n compositionNotification) (compositionNotificationRow, error) {
	if err := validateCompositionNotification(n); err != nil {
		return compositionNotificationRow{}, err
	}
	raw, err := json.Marshal(n)
	if err != nil || len(raw) > domain.MaxContentBytes {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	row := compositionNotificationRow{n.BindingID, n.Version, string(raw), supersessionCaptureDigest(raw)}
	complete, err := json.Marshal(row)
	if err != nil || len(complete) > domain.MaxContentBytes {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	return row, nil
}

func decodeCompositionNotification(row compositionNotificationRow) (compositionNotification, error) {
	var n compositionNotification
	if row.Version != 1 || domain.ValidateID(row.BindingID) != nil || len(row.Notification) > domain.MaxContentBytes ||
		!compositionDigestValid(row.SHA256) || supersessionCaptureDigest([]byte(row.Notification)) != row.SHA256 {
		return n, compositionUnavailable()
	}
	decoder := json.NewDecoder(strings.NewReader(row.Notification))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&n) != nil || decoder.Decode(new(any)) != io.EOF {
		return compositionNotification{}, compositionUnavailable()
	}
	canonical, err := encodeCompositionNotification(n)
	// Round-trip equality rejects duplicates, missing fields, nested unknown
	// fields, array truncation, null scalars/lists and permissive nested decoders.
	if err != nil || canonical != row {
		return compositionNotification{}, compositionUnavailable()
	}
	return n, nil
}

func buildCompositionNotification(in compositionNotificationInputs) (compositionNotificationRow, error) {
	outer, supersession, temporal, err := compositionRequestFingerprints(in.Principal, in.Selector, in.Request)
	if err != nil {
		return compositionNotificationRow{}, err
	}
	requestRaw, _ := json.Marshal(in.Request.Supersession)
	c, w := in.Command, in.Capture
	if w == nil || c.Principal != in.Principal || c.Request != string(requestRaw) || c.Fingerprint != supersession ||
		c.Receipt.CommandID != in.Request.OperationID || c.Receipt.OldID != in.Request.Supersession.OldID ||
		c.Receipt.NewID != in.Request.Supersession.NewID || c.Receipt.OldRevision != in.Request.Supersession.OldRevision+1 ||
		c.Receipt.NewRevision != in.Request.Supersession.NewRevision+1 || w.Version != 1 || w.Principal != c.Principal ||
		w.Receipt != c.Receipt || w.Sequence != c.Sequence || w.Old.Role != "old" || w.New.Role != "new" ||
		w.Old.AtomID != c.Receipt.OldID || w.New.AtomID != c.Receipt.NewID ||
		w.Old.EventID != c.OldEvent || w.New.EventID != c.NewEvent || w.EdgeEvent != c.EdgeEvent ||
		w.Old.Before.Revision != in.Request.Roles[0].BeforeRevision || w.New.Before.Revision != in.Request.Roles[1].BeforeRevision ||
		w.Old.Before.Status != "active" || w.New.Before.Status != "active" ||
		!compositionTimeValid(&w.Old.Before.UpdatedAt) || !compositionTimeValid(&w.New.Before.UpdatedAt) ||
		w.Old.Before.UpdatedAt.UnixMicro() > c.Recorded || w.New.Before.UpdatedAt.UnixMicro() > c.Recorded ||
		in.BeforeFrame.TimelineID != in.Request.Temporal.TimelineID || in.BeforeFrame.Revision != in.Request.Temporal.ExpectedRevision ||
		in.ResultFrame.RecordedAt != c.Recorded || in.ResultFrame.TargetSegmentID != in.Request.Temporal.TargetSegmentID {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	for _, digest := range []string{w.Old.ResultSHA256, w.Old.ProjectionSHA256, w.Old.BeforeSHA256, w.New.ResultSHA256, w.New.ProjectionSHA256, w.New.BeforeSHA256, w.EdgeSHA256} {
		if !compositionDigestValid(digest) {
			return compositionNotificationRow{}, compositionUnavailable()
		}
	}
	if validateSupersessionCapturedClosure(w.BeforeClosure, map[string]int64{w.Old.AtomID: w.Old.Before.Revision, w.New.AtomID: w.New.Before.Revision}) != nil ||
		validateSupersessionCapturedClosure(w.ResultClosure, map[string]int64{w.Old.AtomID: w.Receipt.OldRevision, w.New.AtomID: w.Receipt.NewRevision, w.Receipt.RelationID: 1}) != nil {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	result, err := domain.ApplyTemporalRevision(in.BeforeFrame.Segments, in.Request.Temporal)
	resultRaw, marshalErr := json.Marshal(result)
	actualRaw, actualErr := json.Marshal(in.ResultFrame.Segments)
	if err != nil || marshalErr != nil || actualErr != nil || !bytes.Equal(resultRaw, actualRaw) {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	captureRaw, err := json.Marshal(w)
	if err != nil || len(captureRaw) > domain.MaxContentBytes {
		return compositionNotificationRow{}, compositionUnavailable()
	}
	n := compositionNotification{Version: 1, BindingID: in.BindingID, Principal: in.Principal, OperationID: in.Request.OperationID,
		Selector: in.Selector, OuterFingerprint: outer, SupersessionFingerprint: supersession, TemporalFingerprint: temporal,
		CaptureSHA256: supersessionCaptureDigest(captureRaw), RecordedAt: c.Recorded, ChangeKind: in.Request.Temporal.Kind,
		Arrival: in.Request.Temporal.Arrival, Supersession: compositionNotificationSupersession{c.Receipt, c.OldEvent, c.NewEvent, c.EdgeEvent, c.Sequence},
		BeforeFrame: in.BeforeFrame, ResultFrame: in.ResultFrame}
	for i, role := range in.Request.Roles {
		actual := in.RoleSources[i]
		if actual.Ref != (domain.TemporalReference{AssertionID: role.AssertionID, Version: role.AssertionVersion}) ||
			actual.EvidenceID != role.EvidenceID || !compositionMicrosValid(actual.Created) || !compositionMicrosValid(actual.Observed) ||
			actual.Created > c.Recorded || actual.Observed > c.Recorded {
			return compositionNotificationRow{}, compositionUnavailable()
		}
		event := c.OldEvent
		if i == 1 {
			event = c.NewEvent
		}
		n.Roles[i] = compositionNotificationRole{role.Role, role.AtomID, role.BeforeRevision, role.BeforeRevision + 1, event,
			role.AssertionID, role.AssertionVersion, role.EvidenceID}
	}
	return encodeCompositionNotification(n)
}

// The caller must obtain expected from the actual parent, children, capture,
// role rows and exact frames/sources under the original authorized fence.
// Equality covers every stored field; a self-consistent JSON row alone is not
// evidence that any of those SQL links exists or may be disclosed.
func verifyCompositionNotification(row, expected compositionNotificationRow) error {
	if _, err := decodeCompositionNotification(row); err != nil {
		return err
	}
	if _, err := decodeCompositionNotification(expected); err != nil || row != expected {
		return compositionUnavailable()
	}
	return nil
}
