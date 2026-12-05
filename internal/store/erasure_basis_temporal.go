package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisTemporal = errors.New("invalid native temporal erasure basis")

type erasureBasisTemporalFrame struct {
	Root        string                       `json:"root_evidence_id"`
	Frame       compositionNotificationFrame `json:"frame"`
	Composition *string                      `json:"composition_binding_id"`
}

type erasureBasisTemporalPayload struct {
	State       string   `json:"state"`
	Commitments []string `json:"commitments"`
	Receipt     *string  `json:"redaction_receipt_id"`
	Bytes       *int64   `json:"original_payload_bytes"`
	Redacted    *int64   `json:"redacted_at"`
}

type erasureBasisTemporalComposition struct {
	Binding erasureCompositionBinding   `json:"binding"`
	Payload erasureBasisTemporalPayload `json:"payload"`
}

// This inert capture is restricted to the seven native timeline/composition
// families. It supplies no grant, producer admission, commit or coverage verdict.
func captureErasureBasisTemporalUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"temporal_assertions", "temporal_frames", "temporal_segments", "temporal_reviews", "supersession_temporal_compositions", "supersession_temporal_roles", "supersession_temporal_notifications"}, family) {
		return zero, errErasureBasisTemporal
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	id := parts[0].(string)
	if domain.ValidateID(id) != nil {
		return zero, errErasureBasisTemporal
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	add := func(predicate, target string, revision int64, key ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, revision, key...)
		if e == nil {
			f.Relations = append(f.Relations, r)
		}
		return e
	}
	var metadata any
	switch family {
	case "temporal_assertions":
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(timeline_id),length(root_evidence_id))),0) FROM temporal_assertions WHERE timeline_id=?`, 36, id); err != nil {
			return zero, err
		}
		var root string
		var head int64
		if err = tx.QueryRowContext(ctx, `SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?`, id).Scan(&root, &head); err != nil {
			return zero, err
		}
		if domain.ValidateID(root) != nil || head < 1 || head > 1024 {
			return zero, errErasureBasisTemporal
		}
		var count, lo, hi int64
		if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(revision),0),coalesce(max(revision),0) FROM temporal_frames WHERE timeline_id=?`, id).Scan(&count, &lo, &hi); err != nil {
			return zero, err
		}
		if count != head || lo != 1 || hi != head {
			return zero, errErasureBasisTemporal
		}
		for revision := int64(1); revision <= head; revision++ {
			if _, err = erasureBasisReadTemporalFrame(ctx, tx, id, revision); err != nil {
				return zero, err
			}
			if err = add("frame", "temporal_frames", revision, id, revision); err != nil {
				return zero, err
			}
		}
		if err = add("root", "evidence_records", 1, root); err != nil {
			return zero, err
		}
		metadata = struct {
			Root string `json:"root_evidence_id"`
			Head int64  `json:"current_revision"`
		}{root, head}
		f.NativeRevision = head
	case "temporal_frames", "temporal_segments", "temporal_reviews":
		revision := parts[1].(int64)
		var frame erasureBasisTemporalFrame
		frame, err = erasureBasisReadTemporalFrame(ctx, tx, id, revision)
		if err != nil {
			return zero, err
		}
		f.NativeRevision = revision
		if family == "temporal_frames" {
			metadata = frame
			if err = add("timeline", "temporal_assertions", 0, id); err != nil {
				return zero, err
			}
			if err = add("root", "evidence_records", 1, frame.Root); err != nil {
				return zero, err
			}
			for _, s := range frame.Frame.Segments {
				if err = add("segment", "temporal_segments", revision, id, revision, s.ID); err != nil {
					return zero, err
				}
				if s.ReviewDue != nil {
					if err = add("review", "temporal_reviews", revision, id, revision, s.ID); err != nil {
						return zero, err
					}
				}
			}
			if frame.Composition != nil {
				if err = add("composition", "supersession_temporal_compositions", 1, *frame.Composition); err != nil {
					return zero, err
				}
			}
		} else {
			segmentID := parts[2].(string)
			index := slices.IndexFunc(frame.Frame.Segments, func(s domain.TemporalSegment) bool { return s.ID == segmentID })
			if index < 0 {
				return zero, errErasureBasisTemporal
			}
			segment := frame.Frame.Segments[index]
			if family == "temporal_segments" {
				metadata = struct {
					Ordinal int                    `json:"ordinal"`
					Segment domain.TemporalSegment `json:"segment"`
				}{index, segment}
				if err = add("frame", "temporal_frames", revision, id, revision); err != nil {
					return zero, err
				}
				if err = add("source", "assertion_versions", int64(segment.Source.Version), segment.Source.AssertionID, int64(segment.Source.Version)); err != nil {
					return zero, err
				}
			} else {
				if segment.ReviewDue == nil {
					return zero, errErasureBasisTemporal
				}
				if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(coalesce(length(job_id),0),coalesce(length(dispatch_fingerprint),0))),0) FROM temporal_reviews WHERE timeline_id=? AND revision=? AND segment_id=?`, 64, id, revision, segmentID); err != nil {
					return zero, err
				}
				var due int64
				var job, fp sql.NullString
				if err = tx.QueryRowContext(ctx, `SELECT due_at,job_id,dispatch_fingerprint FROM temporal_reviews WHERE timeline_id=? AND revision=? AND segment_id=?`, id, revision, segmentID).Scan(&due, &job, &fp); err != nil {
					return zero, err
				}
				if due != segment.ReviewDue.UnixMicro() || job.Valid != fp.Valid || job.Valid && (domain.ValidateID(job.String) != nil || !validSHA256(fp.String)) {
					return zero, errErasureBasisTemporal
				}
				var jobID, fingerprint *string
				if job.Valid {
					jobID = &job.String
					fingerprint = &fp.String
					var retained, linked int64
					var oversized bool
					if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM maintenance_jobs WHERE job_id=? AND length(CAST(sources AS BLOB))>4096)`, job.String).Scan(&oversized); err != nil {
						return zero, err
					}
					if oversized {
						return zero, errErasureBasisTemporal
					}
					if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(EXISTS(SELECT 1 FROM json_each(sources) x WHERE json_extract(x.value,'$.kind')='temporal' AND json_extract(x.value,'$.id')=? AND json_extract(x.value,'$.revision')=?)),0) FROM maintenance_jobs WHERE job_id=?`, id, revision, job.String).Scan(&retained, &linked); err != nil {
						return zero, err
					}
					if retained > 1 || retained == 1 && linked != 1 {
						return zero, errErasureBasisTemporal
					}
					if retained == 1 {
						if err = add("dispatch", "maintenance_jobs", 0, job.String); err != nil {
							return zero, err
						}
					}
				}
				metadata = struct {
					Due         int64   `json:"due_at"`
					Job         *string `json:"job_id"`
					Fingerprint *string `json:"dispatch_fingerprint"`
				}{due, jobID, fingerprint}
				if err = add("segment", "temporal_segments", revision, id, revision, segmentID); err != nil {
					return zero, err
				}
			}
		}
	default:
		var b erasureCompositionBinding
		b, err = erasureBasisReadTemporalComposition(ctx, tx, id)
		if err != nil {
			return zero, err
		}
		f.NativeRevision = 1
		if family == "supersession_temporal_roles" {
			role := parts[1].(string)
			index := slices.IndexFunc(b.Roles, func(r compositionNotificationRole) bool { return r.Role == role })
			if index < 0 {
				return zero, errErasureBasisTemporal
			}
			r := b.Roles[index]
			metadata = r
			if err = add("composition", "supersession_temporal_compositions", 1, id); err != nil {
				return zero, err
			}
			if err = add("atom", "atoms", r.ResultRevision, r.AtomID); err != nil {
				return zero, err
			}
			if err = add("event", "events", r.ResultRevision, r.EventID); err != nil {
				return zero, err
			}
			if err = add("source", "assertion_versions", int64(r.AssertionVersion), r.AssertionID, int64(r.AssertionVersion)); err != nil {
				return zero, err
			}
			if err = add("evidence", "evidence_records", 1, r.EvidenceID); err != nil {
				return zero, err
			}
		} else {
			kind := "composition"
			if family == "supersession_temporal_notifications" {
				kind = "composition_notification"
			}
			var payload erasureBasisTemporalPayload
			var relations []erasureBasisSourceRelation
			payload, relations, err = erasureBasisTemporalPayloadCapture(ctx, tx, kind, id)
			if err != nil {
				return zero, err
			}
			f.Relations = append(f.Relations, relations...)
			if family == "supersession_temporal_notifications" {
				metadata = struct {
					Hash    string                      `json:"notification_sha256"`
					Payload erasureBasisTemporalPayload `json:"payload"`
				}{b.NotificationSHA256, payload}
				if payload.State == "original" && payload.Commitments[0] != b.NotificationSHA256 {
					return zero, errErasureBasisTemporal
				}
				if err = add("composition", "supersession_temporal_compositions", 1, id); err != nil {
					return zero, err
				}
			} else {
				metadata = erasureBasisTemporalComposition{b, payload}
				if err = add("before", "temporal_frames", b.Before, b.Timeline, b.Before); err != nil {
					return zero, err
				}
				if err = add("result", "temporal_frames", b.Result, b.Timeline, b.Result); err != nil {
					return zero, err
				}
				if err = add("command", "supersession_commands", 1, b.Principal, b.Operation); err != nil {
					return zero, err
				}
				if err = add("capture", "supersession_history_captures", 1, b.Principal, b.Operation); err != nil {
					return zero, err
				}
				if err = add("notification", "supersession_temporal_notifications", 1, id); err != nil {
					return zero, err
				}
				for _, role := range b.Roles {
					if err = add("role", "supersession_temporal_roles", 1, id, role.Role); err != nil {
						return zero, err
					}
				}
			}
		}
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

// Bound ALL text used by erasureBasisReaderCompositionReaderFrame/erasureBasisReaderTemporalLoadSource before they
// materialize JSON or strings. The 64 segments/1024 revisions are native limits.
func erasureBasisReadTemporalFrame(ctx context.Context, tx erasureBasisReader, id string, revision int64) (erasureBasisTemporalFrame, error) {
	var out erasureBasisTemporalFrame
	if revision < 1 || revision > 1024 {
		return out, errErasureBasisTemporal
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(root_evidence_id),length(timeline_id))),0) FROM temporal_assertions WHERE timeline_id=?`, 36, id); err != nil {
		return out, err
	}
	var head int64
	if err := tx.QueryRowContext(ctx, `SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?`, id).Scan(&out.Root, &head); err != nil {
		return out, err
	}
	if domain.ValidateID(out.Root) != nil || head < revision || head > 1024 {
		return out, errErasureBasisTemporal
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(command_id),length(CAST(principal AS BLOB)),length(fingerprint),length(change_kind),length(arrival),coalesce(length(target_segment_id),0),coalesce(length(composition_binding_id),0))),0) FROM temporal_frames WHERE timeline_id=? AND revision=?`, 256, id, revision); err != nil {
		return out, err
	}
	var count, size int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(segment_id),length(assertion_id))),0) FROM (SELECT * FROM temporal_segments WHERE timeline_id=? AND revision=? LIMIT 65)`, id, revision).Scan(&count, &size); err != nil {
		return out, err
	}
	if count < 1 || count > 64 || size > 36 {
		return out, errErasureBasisTemporal
	}
	var invalid bool
	// Also gate the founding version used by erasureBasisReaderTemporalLoadSource(timeline,1).
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM (SELECT assertion_id,assertion_version FROM temporal_segments WHERE timeline_id=?1 AND revision=?2 UNION SELECT ?3,1) s LEFT JOIN assertion_versions v ON v.assertion_id=s.assertion_id AND v.version=s.assertion_version LEFT JOIN assertions a ON a.assertion_id=v.assertion_id LEFT JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id IS NULL OR a.assertion_id IS NULL OR e.evidence_id IS NULL OR max(length(CAST(v.supporting_roots AS BLOB)),length(CAST(v.opposing_roots AS BLOB)),length(CAST(e.memberships AS BLOB)))>65536 OR length(v.evidence_id)>36)`, id, revision, id).Scan(&invalid); err != nil {
		return out, err
	}
	if invalid {
		return out, errErasureBasisTemporal
	}
	var marker sql.NullString
	var err error
	out.Frame, marker, err = erasureBasisReaderCompositionReaderFrame(ctx, tx, id, int(revision))
	if err != nil {
		return out, err
	}
	if marker.Valid {
		if domain.ValidateID(marker.String) != nil {
			return out, errErasureBasisTemporal
		}
		out.Composition = &marker.String
	}
	// Prove complete review-slot replacement, not just whichever review is asked.
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM temporal_reviews WHERE timeline_id=?1 AND revision=?2) IS NOT (SELECT count(*) FROM temporal_segments WHERE timeline_id=?1 AND revision=?2 AND review_due IS NOT NULL) OR EXISTS(SELECT 1 FROM temporal_reviews r LEFT JOIN temporal_segments s USING(timeline_id,revision,segment_id) WHERE r.timeline_id=?1 AND r.revision=?2 AND (s.segment_id IS NULL OR s.review_due IS NOT r.due_at OR (r.job_id IS NULL)!=(r.dispatch_fingerprint IS NULL) OR length(r.job_id)>36 OR length(r.dispatch_fingerprint)>64))`, id, revision).Scan(&invalid); err != nil {
		return out, err
	}
	if invalid {
		return out, errErasureBasisTemporal
	}
	rows, err := tx.QueryContext(ctx, `SELECT job_id,dispatch_fingerprint FROM temporal_reviews WHERE timeline_id=? AND revision=? LIMIT 65`, id, revision)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var job, fp sql.NullString
		if err = rows.Scan(&job, &fp); err != nil {
			break
		}
		if job.Valid && (domain.ValidateID(job.String) != nil || !validSHA256(fp.String)) {
			err = errErasureBasisTemporal
			break
		}
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	return out, err
}

func erasureBasisReadTemporalComposition(ctx context.Context, tx erasureBasisReader, id string) (erasureCompositionBinding, error) {
	var b erasureCompositionBinding
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(binding_id),length(CAST(principal AS BLOB)),length(operation_id),length(timeline_id),length(target_segment_id),length(outer_fingerprint),length(supersession_fingerprint),length(temporal_fingerprint),length(capture_sha256),length(notification_sha256),length(old_role),length(new_role))),0) FROM supersession_temporal_compositions WHERE binding_id=?`, 256, id); err != nil {
		return b, err
	}
	err := tx.QueryRowContext(ctx, `SELECT binding_id,version,principal,operation_id,timeline_id,before_revision,result_revision,target_segment_id,recorded_at,outer_fingerprint,supersession_fingerprint,temporal_fingerprint,capture_sha256,notification_sha256,old_role,new_role FROM supersession_temporal_compositions WHERE binding_id=?`, id).Scan(&b.Binding, &b.Version, &b.Principal, &b.Operation, &b.Timeline, &b.Before, &b.Result, &b.Target, &b.Recorded, &b.OuterFingerprint, &b.SupersessionFingerprint, &b.TemporalFingerprint, &b.CaptureSHA256, &b.NotificationSHA256, &b.OldRole, &b.NewRole)
	if err != nil {
		return b, err
	}
	if b.Version != 1 || b.Before < 1 || b.Result != b.Before+1 || b.Result > 1024 || b.Recorded < 1 || !scopepolicy.Text(b.Principal) || b.OldRole != "old" || b.NewRole != "new" {
		return b, errErasureBasisTemporal
	}
	for _, v := range []string{b.Binding, b.Operation, b.Timeline, b.Target} {
		if domain.ValidateID(v) != nil {
			return b, errErasureBasisTemporal
		}
	}
	for _, v := range []string{b.OuterFingerprint, b.SupersessionFingerprint, b.TemporalFingerprint, b.CaptureSHA256, b.NotificationSHA256} {
		if !validSHA256(v) {
			return b, errErasureBasisTemporal
		}
	}
	var count, size int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(role),length(atom_id),length(event_id),length(assertion_id),length(evidence_id))),0) FROM (SELECT * FROM supersession_temporal_roles WHERE binding_id=? LIMIT 3)`, id).Scan(&count, &size); err != nil {
		return b, err
	}
	if count != 2 || size > 36 {
		return b, errErasureBasisTemporal
	}
	rows, err := tx.QueryContext(ctx, `SELECT role,atom_id,before_revision,result_revision,event_id,assertion_id,assertion_version,evidence_id FROM supersession_temporal_roles WHERE binding_id=? ORDER BY role DESC LIMIT 3`, id)
	if err != nil {
		return b, err
	}
	for rows.Next() {
		var r compositionNotificationRole
		if err = rows.Scan(&r.Role, &r.AtomID, &r.BeforeRevision, &r.ResultRevision, &r.EventID, &r.AssertionID, &r.AssertionVersion, &r.EvidenceID); err != nil {
			break
		}
		b.Roles = append(b.Roles, r)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return b, err
	}
	if len(b.Roles) != 2 || b.Roles[0].Role != "old" || b.Roles[1].Role != "new" {
		return b, errErasureBasisTemporal
	}
	before, err := erasureBasisReadTemporalFrame(ctx, tx, b.Timeline, b.Before)
	if err != nil {
		return b, err
	}
	after, err := erasureBasisReadTemporalFrame(ctx, tx, b.Timeline, b.Result)
	if err != nil {
		return b, err
	}
	if after.Composition == nil || *after.Composition != id || after.Frame.CommandID != b.Operation || after.Frame.Principal != b.Principal || after.Frame.Fingerprint != b.TemporalFingerprint || after.Frame.RecordedAt != b.Recorded || before.Frame.RecordedAt > b.Recorded || after.Frame.TargetSegmentID != b.Target || (after.Frame.ChangeKind != "correction" && after.Frame.ChangeKind != "world_change") {
		return b, errErasureBasisTemporal
	}
	for i, frame := range []compositionNotificationFrame{before.Frame, after.Frame} {
		r := b.Roles[i]
		segmentID := b.Target
		if i == 1 {
			segmentID = b.Operation
		}
		index := slices.IndexFunc(frame.Segments, func(s domain.TemporalSegment) bool { return s.ID == segmentID })
		if index < 0 || frame.Segments[index].Source.AssertionID != r.AssertionID || frame.Segments[index].Source.Version != r.AssertionVersion || r.BeforeRevision < 1 || r.ResultRevision != r.BeforeRevision+1 {
			return b, errErasureBasisTemporal
		}
		for _, v := range []string{r.AtomID, r.EventID, r.AssertionID, r.EvidenceID} {
			if domain.ValidateID(v) != nil {
				return b, errErasureBasisTemporal
			}
		}
		source, e := erasureBasisReaderTemporalLoadSource(ctx, tx, frame.Segments[index].Source)
		if e != nil {
			return b, e
		}
		if source.EvidenceID != r.EvidenceID {
			return b, errErasureBasisTemporal
		}
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_commands c JOIN supersession_history_captures h USING(principal,command_id) JOIN supersession_temporal_notifications n ON n.binding_id=c.composition_binding_id WHERE c.principal=?1 AND c.command_id=?2 AND c.composition_binding_id=?3 AND c.fingerprint=?4 AND c.recorded_at=?5 AND h.witness_sha256=?6 AND n.version=1 AND n.notification_sha256=?7 AND (SELECT count(*) FROM supersession_commands WHERE composition_binding_id=?3)=1 AND (SELECT count(*) FROM temporal_frames WHERE composition_binding_id=?3)=1)`, b.Principal, b.Operation, id, b.SupersessionFingerprint, b.Recorded, b.CaptureSHA256, b.NotificationSHA256).Scan(&valid)
	if err != nil {
		return b, err
	}
	if !valid {
		return b, errErasureBasisTemporal
	}
	// Command endpoint/event identity is immutable and must match both role rows.
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(command_id),length(fingerprint),length(policy_version),length(relation_id),length(correlation_id),length(old_id),length(new_id),length(old_event),length(new_event),length(relation_event),coalesce(length(composition_binding_id),0))),0) FROM supersession_commands WHERE principal=? AND command_id=?`, 256, b.Principal, b.Operation); err != nil {
		return b, err
	}
	var relation string
	if err = tx.QueryRowContext(ctx, `SELECT relation_id FROM supersession_commands WHERE principal=? AND command_id=?`, b.Principal, b.Operation).Scan(&relation); err != nil {
		return b, err
	}
	command, err := erasureBasisReaderErasureCommandMetadata(ctx, tx, "supersession_command", relation)
	if err != nil {
		return b, err
	}
	if command.Left != b.Roles[0].AtomID || command.Right != b.Roles[1].AtomID || command.LeftRevision != b.Roles[0].ResultRevision || command.RightRevision != b.Roles[1].ResultRevision || command.LeftEvent != b.Roles[0].EventID || command.RightEvent != b.Roles[1].EventID {
		return b, errErasureBasisTemporal
	}
	if command.Policy != "scope-policy-v1" || command.Sequence < 1 || command.HistoryFormat.Valid {
		return b, errErasureBasisTemporal
	}
	for _, v := range []string{command.Relation, command.Correlation, command.RelationEvent} {
		if domain.ValidateID(v) != nil {
			return b, errErasureBasisTemporal
		}
	}
	for _, p := range []struct {
		id, event, kind string
		revision        int64
	}{{command.Left, command.LeftEvent, "superseded", command.LeftRevision}, {command.Right, command.RightEvent, "updated", command.RightRevision}, {command.Relation, command.RelationEvent, "created", 1}} {
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE id=? AND atom_id=? AND atom_revision=? AND kind=? AND command_id=? AND occurred_at=? AND payload_version=1`, p.event, p.id, p.revision, p.kind, command.Correlation, command.Recorded).Scan(&count); err != nil {
			return b, err
		}
		if count != 1 {
			return b, errErasureBasisTemporal
		}
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(principal=?1 AND command_id=?2 AND relation_id=?3 AND ((role='old' AND event_id=?4 AND atom_id=?5 AND other_atom_id=?6) OR (role='new' AND event_id=?7 AND atom_id=?6 AND other_atom_id=?5))),0) FROM supersession_participant_events WHERE principal=?1 AND command_id=?2`, command.Principal, command.Command, command.Relation, command.LeftEvent, command.Left, command.Right, command.RightEvent).Scan(&count, &size); err != nil {
		return b, err
	}
	if count != 2 || size != 2 {
		return b, errErasureBasisTemporal
	}
	return b, nil
}

// Original bodies never leave this function. GC capture proves the native first
// seal/copy/object/receipt binding, and does not synthesize original body hashes.
func erasureBasisTemporalPayloadCapture(ctx context.Context, tx erasureBasisReader, kind, id string) (erasureBasisTemporalPayload, []erasureBasisSourceRelation, error) {
	var out erasureBasisTemporalPayload
	var relations []erasureBasisSourceRelation
	table, columns := "supersession_temporal_compositions", []string{"request", "selector", "receipt"}
	if kind == "composition_notification" {
		table, columns = "supersession_temporal_notifications", []string{"notification"}
	} else if kind != "composition" {
		return out, nil, errErasureBasisTemporal
	}
	var seals int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&seals); err != nil {
		return out, nil, err
	}
	if seals == 1 {
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(receipt_id AS BLOB))),0) FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, 36, kind, id); err != nil {
			return out, nil, err
		}
		matched := ""
		for _, column := range columns {
			if matched != "" {
				matched += " AND "
			}
			matched += "n." + column + " IS m.marker"
		}
		var valid bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_history_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_history_copies c ON c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision JOIN `+table+` n ON n.binding_id=m.copy_id WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=1 AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=1 AND m.redacted_at>=r.recorded_at AND m.payload_bytes BETWEEN 0 AND ? AND EXISTS(SELECT 1 FROM erasure_gc g WHERE g.receipt_id=m.receipt_id) AND m.marker IS json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND `+matched+`)`, kind, id, len(columns)*65536).Scan(&valid)
		if err != nil {
			return out, nil, err
		}
		if !valid {
			return out, nil, errErasureBasisTemporal
		}
		var receipt string
		var size, at int64
		if err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&receipt, &size, &at); err != nil {
			return out, nil, err
		}
		if domain.ValidateID(receipt) != nil {
			return out, nil, errErasureBasisTemporal
		}
		out.State = "redacted"
		out.Receipt = &receipt
		out.Bytes = &size
		out.Redacted = &at
		r, err := erasureBasisRelation(ctx, "redaction", "erasure_history_redactions", 0, kind, id, int64(1))
		if err != nil {
			return out, nil, err
		}
		return out, []erasureBasisSourceRelation{r}, nil
	}
	if seals != 0 {
		return out, nil, errErasureBasisTemporal
	}
	out.State = "original"
	out.Commitments = []string{}
	for _, column := range columns {
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(`+column+` AS BLOB))),0) FROM `+table+` WHERE binding_id=?`, 65536, id); err != nil {
			return out, nil, err
		}
		var body []byte
		var valid bool
		if err := tx.QueryRowContext(ctx, `SELECT CAST(`+column+` AS BLOB),json_valid(`+column+`) AND json_type(`+column+`)='object' AND json_extract(`+column+`,'$.type') IS NOT 'quipu.erasure-redaction/1' FROM `+table+` WHERE binding_id=?`, id).Scan(&body, &valid); err != nil {
			return out, nil, err
		}
		if !valid {
			return out, nil, errErasureBasisTemporal
		}
		out.Commitments = append(out.Commitments, knowledgeHash(body))
	}
	return out, relations, nil
}

func captureErasureBasisTemporal(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisTemporalUsing(ctx, reader, family, nativeKey)
}
