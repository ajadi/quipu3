package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/intake"
)

var errErasureBasisState = errors.New("erasure basis State binding unavailable")

type erasureBasisStateMetadata struct {
	Version      int                            `json:"version"`
	Receipt      string                         `json:"receipt_id,omitempty"`
	Project      string                         `json:"project_scope,omitempty"`
	Kind         string                         `json:"kind,omitempty"`
	Entity       string                         `json:"entity_id,omitempty"`
	Principal    string                         `json:"principal,omitempty"`
	Fingerprint  string                         `json:"fingerprint,omitempty"`
	Epoch        int64                          `json:"policy_epoch,omitempty"`
	Sequence     int64                          `json:"sequence,omitempty"`
	Revision     int64                          `json:"revision,omitempty"`
	Outcome      string                         `json:"outcome,omitempty"`
	At           int64                          `json:"recorded_at"`
	Horizon      int64                          `json:"horizon_sequence,omitempty"`
	ViewCount    int64                          `json:"view_count,omitempty"`
	ContentBytes int64                          `json:"content_bytes,omitempty"`
	BindingsHash string                         `json:"bindings_hash,omitempty"`
	PayloadHash  string                         `json:"payload_hash,omitempty"`
	StatusHash   string                         `json:"status_hash,omitempty"`
	DetailHash   string                         `json:"detail_hash,omitempty"`
	Availability string                         `json:"availability,omitempty"`
	Redaction    *erasureBasisStateRedaction    `json:"redaction,omitempty"`
	Compensation *erasureBasisStateCompensation `json:"compensation,omitempty"`
}

type erasureBasisStateCompensation struct {
	Command        string `json:"command_id"`
	Preview        string `json:"preview_id"`
	Ordinal        int64  `json:"effect_ordinal"`
	Original       string `json:"original_receipt_id"`
	Target         string `json:"target_ref_id"`
	TargetRevision int64  `json:"target_revision"`
}

type erasureBasisStateRedaction struct {
	Receipt string `json:"receipt_id"`
	Bytes   int64  `json:"original_payload_bytes"`
	At      int64  `json:"redacted_at"`
}

// Native transaction-local metadata capture only. This adapter never enrolls
// a writer, activates a basis, authorizes an inverse or recreates lost bodies.
func captureErasureBasisStateUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	if tx == nil {
		return f, errErasureBasisState
	}
	key, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return f, err
	}
	m := erasureBasisStateMetadata{Version: 1}
	add := func(predicate, target string, revision int64, parts ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, revision, parts...)
		if e == nil {
			f.Relations = append(f.Relations, r)
		}
		return e
	}
	switch family {
	case "state_authority", "state_intake_identities", "state_effects":
		var receipt string
		if family == "state_effects" {
			sequence := key[0].(int64)
			if sequence <= 0 {
				return f, errErasureBasisState
			}
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(receipt_id AS BLOB))),0) FROM state_effects WHERE sequence=?`, 36, sequence)
			if err == nil {
				err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM state_effects WHERE sequence=?`, sequence).Scan(&receipt)
			}
		} else {
			receipt = key[0].(string)
		}
		if err != nil {
			return f, err
		}
		identity, e := erasureBasisStateIdentity(ctx, tx, receipt)
		if e != nil {
			return f, e
		}
		m.Receipt, m.Project, m.Kind, m.Entity, m.Principal, m.Fingerprint = receipt, identity.Project, identity.Kind, identity.Entity, identity.Principal, identity.Fingerprint
		m.Sequence, m.Revision, m.Epoch = identity.Sequence, identity.Revision, identity.Epoch
		m.Compensation, err = erasureBasisStateCompensationBinding(ctx, tx, identity)
		if err != nil {
			return f, err
		}
		if family == "state_effects" {
			err = tx.QueryRowContext(ctx, `SELECT outcome,decided_at FROM state_effects WHERE sequence=? AND receipt_id=?`, key[0], receipt).Scan(&m.Outcome, &m.At)
			if err == nil && (m.At <= 0 || m.Outcome != "accepted" && m.Outcome != "unauthorized" && m.Outcome != "stale" && m.Outcome != "conflict" && m.Outcome != "out_of_order") {
				err = errErasureBasisState
			}
		} else {
			err = tx.QueryRowContext(ctx, `SELECT admitted_at FROM state_authority WHERE receipt_id=?`, receipt).Scan(&m.At)
		}
		if err != nil {
			return f, err
		}
		if family != "state_authority" {
			err = add("authority", "state_authority", 0, receipt)
		}
		if err == nil && family != "state_intake_identities" {
			err = add("identity", "state_intake_identities", identity.Revision, receipt)
		}
		if err == nil {
			err = add("source", "intake_events", 1, receipt)
		}
		if err == nil {
			err = add("delivery", "intake_outbox", 0, receipt, "state")
		}
		if err == nil && m.Compensation != nil {
			c := m.Compensation
			err = add("compensation_receipt", "solo_compensation_receipts", m.Revision, c.Command, c.Ordinal)
			if err == nil {
				err = add("original_source", "intake_events", 1, c.Original)
			}
			if err == nil {
				err = add("frozen_preview_effect", "solo_preview_effects", 0, c.Preview, c.Ordinal)
			}
			if err == nil {
				err = add("support_barrier", "solo_support_barriers", c.TargetRevision, c.Command, c.Target, c.TargetRevision)
			}
		}
		if family != "state_authority" {
			f.NativeRevision = identity.Revision
		}
	case "state_projection":
		m, err = erasureBasisStateImage(ctx, tx, 0, key[0].(string), key[1].(string), key[2].(string))
		f.NativeRevision = m.Revision
		if err == nil {
			err = add("accepted_effect", "state_effects", m.Revision, m.Sequence)
		}
		if err == nil && m.Redaction != nil {
			err = add("redaction", "erasure_operational_redactions", 0, "state_projection", erasureStateID(m.Project, m.Kind, m.Entity), m.Revision)
		}
	case "state_retention_views":
		horizon := key[0].(int64)
		if horizon <= 0 {
			return f, errErasureBasisState
		}
		m, err = erasureBasisStateImage(ctx, tx, horizon, key[1].(string), key[2].(string), key[3].(string))
		f.NativeRevision = m.Revision
		if err == nil {
			err = add("accepted_effect", "state_effects", m.Revision, m.Sequence)
		}
		if err == nil {
			err = add("checkpoint", "state_retention_checkpoints", 0, horizon)
		}
		if err == nil && m.Redaction != nil {
			err = add("redaction", "erasure_operational_redactions", 0, "state_view", erasureStateID(m.Project, m.Kind, m.Entity), horizon)
		}
	case "state_retention_checkpoints":
		horizon := key[0].(int64)
		if horizon <= 0 {
			return f, errErasureBasisState
		}
		m, err = erasureBasisStateRetention(ctx, tx, horizon)
		if err == nil {
			rows, e := tx.QueryContext(ctx, `SELECT project_scope,kind,entity_id,revision FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 257`, horizon)
			if e != nil {
				return f, e
			}
			for rows.Next() {
				var project, kind, entity string
				var revision int64
				if e = rows.Scan(&project, &kind, &entity, &revision); e != nil {
					break
				}
				if e = add("retained_view", "state_retention_views", revision, horizon, project, kind, entity); e != nil {
					break
				}
			}
			err = errors.Join(e, rows.Err(), rows.Close())
		}
	case "state_checkpoint":
		if key[0].(int64) != 1 {
			return f, errErasureBasisState
		}
		err = tx.QueryRowContext(ctx, `SELECT sequence,horizon_sequence,updated_at FROM state_checkpoint WHERE singleton=1`).Scan(&m.Sequence, &m.Horizon, &m.At)
		if err == nil && (m.Sequence < 0 || m.Horizon < 0 || m.Horizon > m.Sequence || m.At < 0) {
			err = errErasureBasisState
		}
		if err == nil && m.Horizon > 0 {
			_, err = erasureBasisStateRetention(ctx, tx, m.Horizon)
			if err == nil {
				err = add("retained_checkpoint", "state_retention_checkpoints", 0, m.Horizon)
			}
		}
		if err == nil && m.Sequence > 0 {
			var receipt string
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(receipt_id AS BLOB))),0) FROM intake_events WHERE rowid=?`, 36, m.Sequence)
			if err == nil {
				err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM intake_events WHERE rowid=?`, m.Sequence).Scan(&receipt)
			}
			if err == nil {
				err = add("cursor_source", "intake_events", 1, receipt)
			}
		}
	default:
		return f, errErasureBasisState
	}
	if err != nil {
		return f, err
	}
	if err = ctx.Err(); err != nil {
		return f, err
	}
	f.Metadata, err = json.Marshal(m)
	if err == nil {
		f.MetadataHash = knowledgeHash(f.Metadata)
	}
	return f, err
}

func erasureBasisStateIdentity(ctx context.Context, tx erasureBasisReader, receipt string) (stateIntakeMetadata, error) {
	var zero stateIntakeMetadata
	// Includes every variable-sized string subsequently read by the native
	// metadata join; parent bounds must not be inferred from child bounds.
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(m.receipt_id AS BLOB)),length(CAST(m.project_scope AS BLOB)),length(CAST(m.kind AS BLOB)),length(CAST(m.entity_id AS BLOB)),length(CAST(m.fingerprint AS BLOB)),length(CAST(a.principal AS BLOB)),length(CAST(a.project_scope AS BLOB)),length(CAST(a.fingerprint AS BLOB)),length(CAST(e.event_type AS BLOB)),length(CAST(e.fingerprint AS BLOB)),coalesce(length(CAST(f.project_scope AS BLOB)),0),coalesce(length(CAST(f.kind AS BLOB)),0),coalesce(length(CAST(f.entity_id AS BLOB)),0),coalesce(length(CAST(f.fingerprint AS BLOB)),0),coalesce(length(CAST(f.outcome AS BLOB)),0))),0) FROM state_intake_identities m JOIN state_authority a ON a.receipt_id=m.receipt_id JOIN intake_events e ON e.receipt_id=m.receipt_id LEFT JOIN state_effects f ON f.receipt_id=m.receipt_id WHERE m.receipt_id=?`, 256, receipt)
	if err != nil {
		return zero, err
	}
	m, err := erasureBasisReaderStateIntakeIdentity(ctx, tx, receipt)
	if err != nil {
		return m, err
	}
	source, _, err := erasureBasisReadIntake(ctx, tx, receipt)
	if err != nil {
		return m, err
	}
	if source.Sequence != m.Sequence || source.Fingerprint != m.Fingerprint {
		return m, errErasureBasisState
	}
	if source.PayloadState == "receipt" {
		// Source metadata has already authenticated erasure seals. Routine
		// retention markers bind to their immutable receipt, never today's head.
		var matched int
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_payload_redactions WHERE object_kind='source' AND object_id=? AND object_revision=1) OR EXISTS(SELECT 1 FROM source_retention_receipts r JOIN intake_events e ON e.receipt_id=r.evidence_id WHERE r.evidence_id=? AND r.operation='delete' AND r.state_horizon>=? AND e.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',r.receipt_id) AND EXISTS(SELECT 1 FROM state_effects f WHERE f.receipt_id=e.receipt_id) AND NOT EXISTS(SELECT 1 FROM intake_outbox o WHERE o.receipt_id=e.receipt_id AND o.delivered_at IS NULL))`, receipt, receipt, m.Sequence).Scan(&matched)
		if err == nil && matched != 1 {
			err = errErasureBasisState
		}
		return m, err
	}
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(envelope AS BLOB))),0) FROM intake_events WHERE receipt_id=?`, 65536, receipt)
	if err != nil {
		return m, err
	}
	var body string
	if err = tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE receipt_id=?`, receipt).Scan(&body); err != nil {
		return m, err
	}
	parsed, err := intake.Parse([]byte(body))
	if err != nil || string(parsed.Canonical) != body || parsed.Fingerprint != m.Fingerprint || parsed.ProjectScope() != m.Project {
		return m, errErasureBasisState
	}
	if source.EventType == "state.change/1" {
		change, e := intake.StatePayload(parsed)
		if e != nil || change.Kind != m.Kind || change.EntityID != m.Entity || change.Revision != m.Revision {
			return m, errErasureBasisState
		}
	} else {
		change, e := intake.StateCompensationPayload(parsed)
		if e != nil || change.Kind != m.Kind || change.EntityID != m.Entity || change.Revision != m.Revision {
			return m, errErasureBasisState
		}
		binding, e := erasureBasisStateCompensationBinding(ctx, tx, m)
		if e != nil || binding == nil || binding.Command != change.CommandID || binding.Preview != change.PreviewID || binding.Ordinal != change.EffectOrdinal || binding.Original != change.OriginalReceiptID {
			return m, errErasureBasisState
		}
	}
	return m, err
}

func erasureBasisStateCompensationBinding(ctx context.Context, tx erasureBasisReader, m stateIntakeMetadata) (*erasureBasisStateCompensation, error) {
	var event string
	if err := tx.QueryRowContext(ctx, `SELECT event_type FROM intake_events WHERE receipt_id=?`, m.Receipt).Scan(&event); err != nil {
		return nil, err
	}
	if event != "state.compensation/1" {
		return nil, nil
	}
	// All joins below identify the original immutable producer cohort. No
	// latest command step or current payload head substitutes for this binding.
	const joins = ` FROM solo_compensation_receipts r JOIN solo_commands c ON c.command_id=r.command_id AND c.preview_id=r.preview_id JOIN solo_preview_effects x ON x.preview_id=r.preview_id AND x.ordinal=r.effect_ordinal AND x.target_ref_id=r.target_ref_id JOIN solo_preview_seals z ON z.preview_id=x.preview_id JOIN solo_targets t ON t.target_ref_id=x.target_ref_id JOIN solo_session_effects se ON se.session_id=x.session_id AND se.ordinal=x.session_effect_ordinal JOIN solo_support_barriers b ON b.command_id=c.command_id AND b.target_ref_id=x.target_ref_id AND b.revision=x.target_revision JOIN intake_events i ON i.receipt_id=r.event_id WHERE r.event_id=? AND r.resulting_revision=? AND c.operation='withdraw.apply' AND c.principal=? AND c.project_scope=? AND i.source_namespace='solo:'||c.command_id AND i.event_id=i.receipt_id AND x.disposition='apply' AND x.inverse_kind='state' AND t.target_kind='state' AND t.project_scope=? AND t.state_kind=? AND t.entity_id=? AND se.origin_kind='intake' AND r.resulting_revision>x.expected_head`
	args := []any{m.Receipt, m.Revision, m.Principal, m.Project, m.Project, m.Kind, m.Entity}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(c.command_id AS BLOB)),length(CAST(r.preview_id AS BLOB)),length(CAST(se.origin_id AS BLOB)),length(CAST(t.target_ref_id AS BLOB)))),0)`+joins, 256, args...); err != nil {
		return nil, err
	}
	var b erasureBasisStateCompensation
	err := tx.QueryRowContext(ctx, `SELECT c.command_id,r.preview_id,r.effect_ordinal,se.origin_id,t.target_ref_id,x.target_revision`+joins, args...).Scan(&b.Command, &b.Preview, &b.Ordinal, &b.Original, &b.Target, &b.TargetRevision)
	if err != nil {
		return nil, err
	}
	var source int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM state_intake_identities WHERE receipt_id=? AND project_scope=? AND kind=? AND entity_id=?`, b.Original, m.Project, m.Kind, m.Entity).Scan(&source)
	if err != nil {
		return nil, err
	}
	if source != 1 {
		return nil, errErasureBasisState
	}
	return &b, nil
}

func erasureBasisStateImage(ctx context.Context, tx erasureBasisReader, horizon int64, project, kind, entity string) (erasureBasisStateMetadata, error) {
	m := erasureBasisStateMetadata{Version: 1, Project: project, Kind: kind, Entity: entity, Horizon: horizon}
	var status, detail, body string
	if horizon == 0 {
		err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(project_scope AS BLOB)),length(CAST(kind AS BLOB)),length(CAST(entity_id AS BLOB)),length(CAST(status AS BLOB)),length(CAST(detail AS BLOB)))),0) FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, 65536, project, kind, entity)
		if err != nil {
			return m, err
		}
		if err = tx.QueryRowContext(ctx, `SELECT revision,source_sequence,updated_at,status,detail FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, project, kind, entity).Scan(&m.Revision, &m.Sequence, &m.At, &status, &detail); err != nil {
			return m, err
		}
	} else {
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(bindings_hash AS BLOB))),0) FROM state_retention_checkpoints WHERE horizon_sequence=? AND view_count BETWEEN 0 AND 256 AND content_bytes BETWEEN 0 AND 65536 AND recorded_at>0`, 64, horizon); err != nil {
			return m, err
		}
		err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(project_scope AS BLOB)),length(CAST(kind AS BLOB)),length(CAST(entity_id AS BLOB)),length(CAST(payload AS BLOB)),length(CAST(payload_hash AS BLOB)))),0) FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, 65536, horizon, project, kind, entity)
		if err != nil {
			return m, err
		}
		if err = tx.QueryRowContext(ctx, `SELECT revision,source_sequence,payload,payload_hash FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, horizon, project, kind, entity).Scan(&m.Revision, &m.Sequence, &body, &m.PayloadHash); err != nil {
			return m, err
		}
	}
	var receipt string
	var matched int
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(receipt_id AS BLOB))),0) FROM state_effects WHERE sequence=?`, 36, m.Sequence)
	if err != nil {
		return m, err
	}
	err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM state_effects WHERE sequence=? AND project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, m.Sequence, project, kind, entity, m.Revision).Scan(&receipt)
	if err != nil {
		return m, err
	}
	identity, err := erasureBasisStateIdentity(ctx, tx, receipt)
	if err != nil {
		return m, err
	}
	m.Receipt = identity.Receipt
	m.Compensation, err = erasureBasisStateCompensationBinding(ctx, tx, identity)
	if err != nil {
		return m, err
	}
	err = tx.QueryRowContext(ctx, `SELECT max(sequence)=? FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND (?=0 OR sequence<=?)`, m.Sequence, project, kind, entity, horizon, horizon).Scan(&matched)
	if err != nil || matched != 1 {
		return m, errErasureBasisState
	}
	var observed int64
	if err = tx.QueryRowContext(ctx, `SELECT observed_at FROM intake_events WHERE receipt_id=?`, receipt).Scan(&observed); err != nil {
		return m, err
	}
	sealKind, sealRevision := "state_projection", m.Revision
	if horizon > 0 {
		sealKind, sealRevision = "state_view", horizon
	}
	m.Redaction, err = erasureBasisStateSeal(ctx, tx, sealKind, project, kind, entity, sealRevision)
	if err != nil {
		return m, err
	}
	if horizon == 0 && m.At != observed {
		return m, errErasureBasisState
	}
	if horizon > 0 && !validSHA256(m.PayloadHash) {
		return m, errErasureBasisState
	}
	m.At = observed
	if m.Redaction != nil {
		return m, nil
	}
	if horizon > 0 {
		var view StateView
		if !validSHA256(m.PayloadHash) || knowledgeHash([]byte(body)) != m.PayloadHash || json.Unmarshal([]byte(body), &view) != nil {
			return m, errErasureBasisState
		}
		canonical, e := json.Marshal(view)
		if e != nil || string(canonical) != body || view.ProjectScope != project || view.Kind != kind || view.EntityID != entity || view.Revision != m.Revision || view.SourceSequence != m.Sequence || view.ObservedAt.UnixMicro() != observed || view.Availability != "current" && view.Availability != "absent" {
			return m, errErasureBasisState
		}
		m.Availability, m.At, status, detail = view.Availability, observed, view.Status, view.Detail
	} else if m.At != observed {
		return m, errErasureBasisState
	}
	m.StatusHash, m.DetailHash = knowledgeHash([]byte(status)), knowledgeHash([]byte(detail))
	if horizon == 0 {
		m.Availability = "current"
		if status == "" {
			m.Availability = "absent"
		}
	}
	// The image grammar and original admitted content remain separate checks.
	// Receipt-only sources retain identity, not a recoverable original body.
	var eventType, payloadState string
	if err = tx.QueryRowContext(ctx, `SELECT event_type,payload_state FROM intake_events WHERE receipt_id=?`, receipt).Scan(&eventType, &payloadState); err != nil {
		return m, err
	}
	if eventType == "state.change/1" && m.Availability != "current" {
		return m, errErasureBasisState
	}
	if m.Availability == "current" {
		payload, _ := json.Marshal(intake.StateChange{Kind: kind, EntityID: entity, Revision: m.Revision, Status: status, Detail: detail})
		if _, err = intake.StatePayload(intake.Parsed{Envelope: intake.Envelope{EventType: "state.change/1", Payload: payload}}); err != nil {
			return m, err
		}
	} else if m.Availability == "absent" && (status != "" || detail != "") {
		return m, errErasureBasisState
	}
	if payloadState == "original" {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(envelope AS BLOB))),0) FROM intake_events WHERE receipt_id=?`, 65536, receipt); err != nil {
			return m, err
		}
		var envelope string
		if err = tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE receipt_id=?`, receipt).Scan(&envelope); err != nil {
			return m, err
		}
		parsed, e := intake.Parse([]byte(envelope))
		if e != nil {
			return m, e
		}
		if eventType == "state.change/1" {
			change, e := intake.StatePayload(parsed)
			if e != nil || change.Status != status || change.Detail != detail {
				return m, errErasureBasisState
			}
		} else {
			change, e := intake.StateCompensationPayload(parsed)
			if e != nil || change.Status != status || change.Detail != detail || change.Present != (m.Availability == "current") {
				return m, errErasureBasisState
			}
		}
	}
	return m, nil
}

func erasureBasisStateSeal(ctx context.Context, tx erasureBasisReader, copyKind, project, kind, entity string, revision int64) (*erasureBasisStateRedaction, error) {
	id := erasureStateID(project, kind, entity)
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, copyKind, id, revision).Scan(&count); err != nil {
		return nil, err
	}
	var table, key, body, marker string
	args := []any{project, kind, entity}
	if copyKind == "state_projection" {
		table, key, body, marker = "state_projection", `n.project_scope=? AND n.kind=? AND n.entity_id=? AND n.revision=?`, `n.status=m.marker AND n.detail=m.marker`, `CASE WHEN json_valid(status) THEN json_extract(status,'$.type')='quipu.erasure-redaction/1' ELSE 0 END OR CASE WHEN json_valid(detail) THEN json_extract(detail,'$.type')='quipu.erasure-redaction/1' ELSE 0 END`
	} else {
		table, key, body, marker = "state_retention_views", `n.project_scope=? AND n.kind=? AND n.entity_id=? AND n.horizon_sequence=?`, `n.payload=m.marker`, `CASE WHEN json_valid(payload) THEN json_extract(payload,'$.type')='quipu.erasure-redaction/1' ELSE 0 END`
	}
	args = append(args, revision)
	if count == 0 {
		var forged int
		err := tx.QueryRowContext(ctx, `SELECT coalesce(`+marker+`,0) FROM `+table+` n WHERE `+key, args...).Scan(&forged)
		if err == nil && forged != 0 {
			err = errErasureBasisState
		}
		return nil, err
	}
	if count != 1 {
		return nil, errErasureBasisState
	}
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(copy_id AS BLOB)),length(CAST(marker AS BLOB)))),0) FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, 512, copyKind, id, revision)
	if err != nil {
		return nil, err
	}
	var matched int
	args = append(args, copyKind, id, revision)
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_operational_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_operational_copies c ON c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision JOIN `+table+` n ON `+key+` WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=m.copy_revision AND m.payload_bytes BETWEEN 0 AND 131072 AND m.redacted_at>0 AND r.recorded_at<=m.redacted_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND `+body, args...).Scan(&matched)
	if err != nil {
		return nil, err
	}
	if matched != 1 {
		return nil, errErasureBasisState
	}
	var m erasureBasisStateRedaction
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_operational_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, copyKind, id, revision).Scan(&m.Receipt, &m.Bytes, &m.At)
	return &m, err
}

func erasureBasisStateRetention(ctx context.Context, tx erasureBasisReader, horizon int64) (erasureBasisStateMetadata, error) {
	m := erasureBasisStateMetadata{Version: 1, Horizon: horizon}
	err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(bindings_hash AS BLOB))),0) FROM state_retention_checkpoints WHERE horizon_sequence=?`, 64, horizon)
	if err != nil {
		return m, err
	}
	err = tx.QueryRowContext(ctx, `SELECT view_count,content_bytes,bindings_hash,recorded_at FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&m.ViewCount, &m.ContentBytes, &m.BindingsHash, &m.At)
	if err != nil {
		return m, err
	}
	if m.ViewCount < 0 || m.ViewCount > 256 || m.ContentBytes < 0 || m.ContentBytes > 65536 || !validSHA256(m.BindingsHash) || m.At <= 0 {
		return m, errErasureBasisState
	}
	var count, maxBytes int64
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(project_scope AS BLOB)),length(CAST(kind AS BLOB)),length(CAST(entity_id AS BLOB)),length(CAST(payload_hash AS BLOB)),length(CAST(payload AS BLOB)))),0) FROM state_retention_views WHERE horizon_sequence=?`, horizon).Scan(&count, &maxBytes)
	if err != nil {
		return m, err
	}
	if count != m.ViewCount || maxBytes > 65536 {
		return m, errErasureBasisState
	}
	type child struct {
		project, kind, entity, hash string
		revision, sequence, bytes   int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,payload_hash,length(CAST(payload AS BLOB)) FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 257`, horizon)
	if err != nil {
		return m, err
	}
	var children []child
	for rows.Next() {
		var c child
		if err = rows.Scan(&c.project, &c.kind, &c.entity, &c.revision, &c.sequence, &c.hash, &c.bytes); err != nil {
			break
		}
		children = append(children, c)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return m, err
	}
	// Original byte accounting survives scrubbed marker replacement. Establish
	// the producer's total byte quota before reading any retained view body.
	var total int64
	for i := range children {
		c := &children[i]
		seal, e := erasureBasisStateSeal(ctx, tx, "state_view", c.project, c.kind, c.entity, horizon)
		if e != nil {
			return m, e
		}
		if seal != nil {
			c.bytes = seal.Bytes
		}
		total += c.bytes
		if total > 65536 || c.sequence > horizon || !validSHA256(c.hash) {
			return m, errErasureBasisState
		}
	}
	if total != m.ContentBytes {
		return m, errErasureBasisState
	}
	bindings := make([]stateRetentionBinding, 0, len(children))
	for _, c := range children {
		view, e := erasureBasisStateImage(ctx, tx, horizon, c.project, c.kind, c.entity)
		if e != nil {
			return m, e
		}
		_ = view
		bindings = append(bindings, stateRetentionBinding{c.project, c.kind, c.entity, c.revision, c.sequence, c.hash, int(c.bytes)})
	}
	var entities int64
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT project_scope,kind,entity_id FROM state_effects WHERE outcome='accepted' AND sequence<=? GROUP BY project_scope,kind,entity_id)`, horizon).Scan(&entities)
	if err != nil {
		return m, err
	}
	canonical, _ := json.Marshal(bindings)
	if entities != m.ViewCount || total != m.ContentBytes || knowledgeHash(canonical) != m.BindingsHash {
		return m, errErasureBasisState
	}
	return m, nil
}

func captureErasureBasisState(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisStateUsing(ctx, reader, family, nativeKey)
}
