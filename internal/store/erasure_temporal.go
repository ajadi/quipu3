package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Frames hold references rather than source bodies. They still enter the
// closure: retained dispatch input and managed compositions depend on them.
type erasureTemporalBinding struct {
	Root        string
	Frame       compositionNotificationFrame
	Composition sql.NullString
}

func (p *erasureSeeds) temporalCopy(ctx context.Context, tx *sql.Tx, id string, revision int64) (erasureObjectKey, error) {
	key := erasureObjectKey{"temporal", id, revision}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	var b erasureTemporalBinding
	var current int64
	if err := tx.QueryRowContext(ctx, `SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?`, id).Scan(&b.Root, &current); err != nil {
		return key, err
	}
	if revision < 1 || revision > current || current > domain.MaxKnowledgeRevisions {
		return key, erasureNotFound()
	}
	var err error
	b.Frame, b.Composition, err = compositionReaderFrame(ctx, tx, id, int(revision))
	if err != nil || b.Composition.Valid && domain.ValidateID(b.Composition.String) != nil {
		return key, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	if err = p.operationalAuthority(ctx, tx, "temporal", id, revision); err != nil {
		return key, err
	}
	if key, err = p.addObject("temporal", id, revision, b); err != nil {
		return key, err
	}
	// Dispatch is mutable until first publication, so it is not part of the
	// immutable frame binding. Every retained dispatched job is a separate copy.
	type review struct {
		segment          string
		due              int64
		job, fingerprint sql.NullString
	}
	rows, err := tx.QueryContext(ctx, `SELECT segment_id,due_at,job_id,dispatch_fingerprint FROM temporal_reviews WHERE timeline_id=? AND revision=? ORDER BY segment_id LIMIT 65`, id, revision)
	if err != nil {
		return key, err
	}
	var reviews []review
	for rows.Next() {
		var r review
		if err = rows.Scan(&r.segment, &r.due, &r.job, &r.fingerprint); err != nil {
			break
		}
		reviews = append(reviews, r)
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err != nil {
		return key, err
	}
	if closeErr != nil {
		return key, closeErr
	}
	expected := 0
	for _, segment := range b.Frame.Segments {
		if segment.ReviewDue != nil {
			expected++
		}
	}
	if len(reviews) != expected {
		return key, erasureNotFound()
	}
	for _, r := range reviews {
		index := slices.IndexFunc(b.Frame.Segments, func(s domain.TemporalSegment) bool { return s.ID == r.segment })
		if index < 0 || b.Frame.Segments[index].ReviewDue == nil || b.Frame.Segments[index].ReviewDue.UnixMicro() != r.due ||
			r.job.Valid != r.fingerprint.Valid || r.job.Valid && (domain.ValidateID(r.job.String) != nil || !validSHA256(r.fingerprint.String)) {
			return key, erasureNotFound()
		}
		if r.job.Valid {
			var retained, linked int
			if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(EXISTS(SELECT 1 FROM json_each(sources) r WHERE
			 json_extract(r.value,'$.kind')='temporal' AND json_extract(r.value,'$.id')=? AND json_extract(r.value,'$.revision')=?)),0)
			 FROM maintenance_jobs WHERE job_id=?`, id, revision, r.job.String).Scan(&retained, &linked); err != nil {
				return key, err
			}
			if retained == 0 {
				continue // Normal maintenance cleanup retains the dispatch identity.
			}
			if retained != 1 || linked != 1 {
				return key, erasureNotFound()
			}
			job, err := p.operationalJob(ctx, tx, r.job.String)
			if err != nil {
				return key, err
			}
			if err = p.addEdge(key, job); err != nil {
				return key, err
			}
		}
	}
	return key, supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) temporalCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	var query string
	var args []any
	switch from.Kind {
	case "evidence":
		query = `SELECT f.timeline_id,f.revision FROM temporal_frames f JOIN temporal_assertions t ON t.timeline_id=f.timeline_id WHERE t.root_evidence_id=?
		 UNION SELECT s.timeline_id,s.revision FROM temporal_segments s JOIN assertion_versions v ON v.assertion_id=s.assertion_id AND v.version=s.assertion_version WHERE v.evidence_id=? ORDER BY 1,2`
		args = []any{from.ID, from.ID}
	case "assertion":
		query = `SELECT DISTINCT timeline_id,revision FROM temporal_segments WHERE assertion_id=? AND assertion_version=? ORDER BY timeline_id,revision`
		args = []any{from.ID, from.Revision}
	default:
		return nil
	}
	deps, err := erasureDependencies(ctx, tx, query, args...)
	if err != nil {
		return err
	}
	for _, d := range deps {
		key, err := p.temporalCopy(ctx, tx, d.id, d.revision)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}

type erasureCompositionBinding struct {
	Binding, Principal, Operation, Timeline, Target                string
	Version, Before, Result, Recorded                              int64
	OuterFingerprint, SupersessionFingerprint, TemporalFingerprint string
	CaptureSHA256, NotificationSHA256                              string
	OldRole, NewRole                                               string
	Roles                                                          []compositionNotificationRole
}

func (p *erasureSeeds) compositionCopy(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"composition", id, 1}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	var b erasureCompositionBinding
	err := tx.QueryRowContext(ctx, `SELECT binding_id,version,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id,recorded_at,
	 outer_fingerprint,supersession_fingerprint,temporal_fingerprint,capture_sha256,notification_sha256,old_role,new_role
	 FROM supersession_temporal_compositions WHERE binding_id=?`, id).Scan(&b.Binding, &b.Version, &b.Principal, &b.Operation, &b.Timeline,
		&b.Before, &b.Result, &b.Target, &b.Recorded, &b.OuterFingerprint, &b.SupersessionFingerprint, &b.TemporalFingerprint,
		&b.CaptureSHA256, &b.NotificationSHA256, &b.OldRole, &b.NewRole)
	if err != nil {
		return key, err
	}
	if b.Binding != id || b.Version != 1 || !scopepolicy.Text(b.Principal) || len(b.Principal) > 256 || b.Before < 1 ||
		b.Result != b.Before+1 || b.Result > domain.MaxKnowledgeRevisions || b.Recorded < 1 || b.OldRole != "old" || b.NewRole != "new" {
		return key, erasureNotFound()
	}
	for _, value := range []string{b.Binding, b.Operation, b.Timeline, b.Target} {
		if domain.ValidateID(value) != nil {
			return key, erasureNotFound()
		}
	}
	for _, value := range []string{b.OuterFingerprint, b.SupersessionFingerprint, b.TemporalFingerprint, b.CaptureSHA256, b.NotificationSHA256} {
		if !validSHA256(value) {
			return key, erasureNotFound()
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT role,atom_id,before_revision,result_revision,event_id,assertion_id,assertion_version,evidence_id FROM supersession_temporal_roles WHERE binding_id=? ORDER BY role DESC LIMIT 3`, id)
	if err != nil {
		return key, err
	}
	for rows.Next() {
		var role compositionNotificationRole
		if err = rows.Scan(&role.Role, &role.AtomID, &role.BeforeRevision, &role.ResultRevision, &role.EventID, &role.AssertionID, &role.AssertionVersion, &role.EvidenceID); err != nil {
			break
		}
		b.Roles = append(b.Roles, role)
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err != nil {
		return key, err
	}
	if closeErr != nil {
		return key, closeErr
	}
	if len(b.Roles) != 2 || b.Roles[0].Role != "old" || b.Roles[1].Role != "new" {
		return key, erasureNotFound()
	}
	before, _, err := compositionReaderFrame(ctx, tx, b.Timeline, int(b.Before))
	if err != nil {
		return key, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	result, marker, err := compositionReaderFrame(ctx, tx, b.Timeline, int(b.Result))
	if err != nil || !marker.Valid || marker.String != id || result.CommandID != b.Operation || result.Principal != b.Principal ||
		result.Fingerprint != b.TemporalFingerprint || result.RecordedAt != b.Recorded || before.RecordedAt > b.Recorded ||
		result.TargetSegmentID != b.Target || result.ChangeKind != "correction" && result.ChangeKind != "world_change" {
		return key, erasureNotFound()
	}
	for i, frame := range []compositionNotificationFrame{before, result} {
		segmentID := b.Target
		if i == 1 {
			segmentID = b.Operation
		}
		index := slices.IndexFunc(frame.Segments, func(s domain.TemporalSegment) bool { return s.ID == segmentID })
		role := b.Roles[i]
		if index < 0 || frame.Segments[index].Source.AssertionID != role.AssertionID || frame.Segments[index].Source.Version != role.AssertionVersion ||
			role.BeforeRevision < 1 || role.ResultRevision != role.BeforeRevision+1 {
			return key, erasureNotFound()
		}
		source, err := temporalLoadSource(ctx, tx, frame.Segments[index].Source)
		if err != nil || source.EvidenceID != role.EvidenceID {
			return key, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
		if err = p.operationalAuthority(ctx, tx, "temporal", b.Timeline, int64(frame.Revision)); err != nil {
			return key, err
		}
	}
	var relation string
	var commands, frames, version int64
	var capture, notification string
	err = tx.QueryRowContext(ctx, `SELECT c.relation_id,
	 (SELECT count(*) FROM supersession_commands WHERE composition_binding_id=?),
	 (SELECT count(*) FROM temporal_frames WHERE composition_binding_id=?),h.witness_sha256,n.version,n.notification_sha256
	 FROM supersession_commands c JOIN supersession_history_captures h ON h.principal=c.principal AND h.command_id=c.command_id
	 JOIN supersession_temporal_notifications n ON n.binding_id=c.composition_binding_id
	 WHERE c.principal=? AND c.command_id=? AND c.composition_binding_id=?`, id, id, b.Principal, b.Operation, id).Scan(&relation, &commands, &frames, &capture, &version, &notification)
	if err != nil {
		return key, err
	}
	if commands != 1 || frames != 1 || capture != b.CaptureSHA256 || version != 1 || notification != b.NotificationSHA256 {
		return key, erasureNotFound()
	}
	command, err := erasureCommandMetadata(ctx, tx, "supersession_command", relation)
	if err != nil || command.Fingerprint != b.SupersessionFingerprint || command.Recorded != b.Recorded ||
		command.Left != b.Roles[0].AtomID || command.Right != b.Roles[1].AtomID ||
		command.LeftRevision != b.Roles[0].ResultRevision || command.RightRevision != b.Roles[1].ResultRevision ||
		command.LeftEvent != b.Roles[0].EventID || command.RightEvent != b.Roles[1].EventID {
		return key, erasureNotFound()
	}
	commandKey, err := p.historicalCommand(ctx, tx, "supersession_command", relation)
	if err != nil {
		return key, err
	}
	if key, err = p.addObject("composition", id, 1, b); err != nil {
		return key, err
	}
	notificationKey, err := p.addObject("composition_notification", id, 1, struct{ SHA256 string }{notification})
	if err != nil {
		return key, err
	}
	if err = p.addEdge(key, notificationKey); err != nil {
		return key, err
	}
	return key, p.addEdge(key, commandKey)
}

func (p *erasureSeeds) compositionCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	var query string
	var args []any
	switch from.Kind {
	case "atom":
		query = `SELECT DISTINCT binding_id,1 FROM supersession_temporal_roles WHERE atom_id=? ORDER BY binding_id`
		args = []any{from.ID}
	case "evidence":
		query = `SELECT DISTINCT binding_id,1 FROM supersession_temporal_roles WHERE evidence_id=? ORDER BY binding_id`
		args = []any{from.ID}
	case "assertion":
		query = `SELECT DISTINCT binding_id,1 FROM supersession_temporal_roles WHERE assertion_id=? AND assertion_version=? ORDER BY binding_id`
		args = []any{from.ID, from.Revision}
	case "temporal":
		query = `SELECT binding_id,1 FROM supersession_temporal_compositions WHERE timeline_id=? AND (before_revision=? OR result_revision=?)
		 UNION SELECT composition_binding_id,1 FROM temporal_frames WHERE timeline_id=? AND revision=? AND composition_binding_id IS NOT NULL ORDER BY 1`
		args = []any{from.ID, from.Revision, from.Revision, from.ID, from.Revision}
	case "supersession_command":
		query = `SELECT composition_binding_id,1 FROM supersession_commands WHERE relation_id=? AND composition_binding_id IS NOT NULL ORDER BY composition_binding_id`
		args = []any{from.ID}
	default:
		return nil
	}
	deps, err := erasureDependencies(ctx, tx, query, args...)
	if err != nil {
		return err
	}
	for _, d := range deps {
		key, err := p.compositionCopy(ctx, tx, d.id)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}
