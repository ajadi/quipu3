package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisSolo = errors.New("invalid native Solo erasure basis")

var erasureBasisSoloFamilies = []string{
	"solo_sessions", "solo_session_admissions", "solo_session_consumers", "solo_session_admission_seals", "solo_session_consumer_receipts", "solo_session_phases",
	"solo_commands", "solo_command_initial_steps", "solo_session_effects", "solo_effect_sources", "solo_effect_seals", "solo_previews", "solo_preview_effects", "solo_preview_seals", "solo_command_steps", "solo_compensation_receipts", "solo_support_barriers", "solo_integrity_jobs", "solo_integrity_steps", "solo_restore_dispositions", "solo_historical_authority",
}

type erasureBasisSoloCommandMetadata struct {
	CommandID     string  `json:"command_id"`
	CoreID        string  `json:"core_id"`
	Principal     string  `json:"principal"`
	BindingKind   string  `json:"binding_kind"`
	BindingID     string  `json:"binding_id"`
	Project       string  `json:"project_scope"`
	Operation     string  `json:"operation"`
	Digest        string  `json:"request_digest"`
	PayloadID     string  `json:"request_payload_id"`
	Preview       *string `json:"preview_id"`
	GrantID       *string `json:"grant_id"`
	GrantRevision *int64  `json:"grant_revision"`
	Epoch         int64   `json:"policy_epoch"`
	Admitted      int64   `json:"admitted_at"`
}

func (m erasureBasisSoloCommandMetadata) owner() erasureBasisSoloSessionMetadata {
	return erasureBasisSoloSessionMetadata{CoreID: m.CoreID, Principal: m.Principal, BindingKind: m.BindingKind, BindingID: m.BindingID, Project: m.Project}
}

type erasureBasisSoloStepMetadata struct {
	CommandID string  `json:"command_id"`
	Step      int64   `json:"step"`
	Previous  *string `json:"previous_digest"`
	Digest    string  `json:"step_digest"`
	State     string  `json:"state"`
	Cursor    int64   `json:"next_effect_ordinal"`
	Epoch     int64   `json:"policy_epoch"`
	PostID    string  `json:"postcondition_payload_id"`
	ResultID  string  `json:"result_payload_id"`
	At        int64   `json:"occurred_at"`
}

func (c *erasureBasisSoloCapture) command(id string) (erasureBasisSoloCommandMetadata, error) {
	var m erasureBasisSoloCommandMetadata
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(core_id AS BLOB)))=36 AND max(length(CAST(principal AS BLOB))) BETWEEN 1 AND 512 AND max(length(CAST(binding_kind AS BLOB)))<=6 AND max(length(CAST(binding_id AS BLOB))) BETWEEN 1 AND 128 AND max(length(CAST(project_scope AS BLOB)))<=520 AND max(length(CAST(operation AS BLOB)))<=32 AND max(length(CAST(request_digest AS BLOB)))=64 AND max(length(CAST(request_payload_id AS BLOB)))=36 AND coalesce(max(length(CAST(preview_id AS BLOB))),0)<=36 AND coalesce(max(length(CAST(grant_id AS BLOB))),0)<=36 FROM solo_commands WHERE command_id=?`, id)
	if err != nil {
		return m, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT command_id,core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,preview_id,grant_id,grant_revision,policy_epoch,admitted_at FROM solo_commands WHERE command_id=?`, id).Scan(&m.CommandID, &m.CoreID, &m.Principal, &m.BindingKind, &m.BindingID, &m.Project, &m.Operation, &m.Digest, &m.PayloadID, &m.Preview, &m.GrantID, &m.GrantRevision, &m.Epoch, &m.Admitted)
	if err != nil {
		return m, err
	}
	if domain.ValidateSoloID(m.CoreID) != nil || !scopepolicy.Text(m.Principal) || !scopepolicy.Text(m.BindingID) || !scopepolicy.ScopeID(m.Project) || !strings.HasPrefix(m.Project, "project:") || !validSHA256(m.Digest) || m.Epoch < 1 || m.Admitted < 1 || !slices.Contains([]string{"correct.value", "correct.assertion", "correct.supersession", "session.begin", "session.seal", "withdraw.preview", "withdraw.apply", "command.resume", "integrity.start", "integrity.step", "rebuild.preview", "rebuild.apply", "snapshot", "restore.preview", "restore.apply", "restore.disposition"}, m.Operation) {
		return m, errErasureBasisSolo
	}
	if m.BindingKind == "local" {
		if m.GrantID != nil || m.GrantRevision != nil {
			return m, errErasureBasisSolo
		}
	} else if m.BindingKind == "client" {
		if m.GrantID == nil || m.GrantRevision == nil || *m.GrantRevision < 1 || domain.ValidateSoloID(*m.GrantID) != nil || slices.Contains([]string{"integrity.start", "integrity.step", "rebuild.preview", "rebuild.apply", "snapshot", "restore.preview", "restore.apply", "restore.disposition"}, m.Operation) {
			return m, errErasureBasisSolo
		}
		// Current renewal expiry/actions do not replace the immutable admitted grant revision.
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM client_grants WHERE grant_id=? AND owner_principal=? AND client_id=? AND project_scope=? AND revision>=? AND policy_epoch>=?)`, *m.GrantID, m.Principal, m.BindingID, m.Project, *m.GrantRevision, m.Epoch)
	} else {
		return m, errErasureBasisSolo
	}
	if err == nil {
		err = c.payload(m.PayloadID, m.owner(), m.Epoch, 0)
	}
	if err == nil {
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND content_digest=?) AND EXISTS(SELECT 1 FROM core_metadata WHERE core_id=?) AND EXISTS(SELECT 1 FROM solo_command_initial_steps WHERE command_id=? AND step=1) AND EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND step=1)`, m.PayloadID, m.Digest, m.CoreID, id, id)
	}
	if err == nil && slices.Contains([]string{"withdraw.apply", "rebuild.apply", "restore.apply"}, m.Operation) {
		if m.Preview == nil || domain.ValidateSoloID(*m.Preview) != nil {
			return m, errErasureBasisSolo
		}
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_previews p JOIN solo_preview_seals z ON z.preview_id=p.preview_id JOIN solo_commands a ON a.command_id=p.command_id WHERE p.preview_id=? AND p.kind=CASE ? WHEN 'withdraw.apply' THEN 'withdrawal' WHEN 'rebuild.apply' THEN 'repair' ELSE 'restore' END AND a.core_id=? AND a.principal=? AND a.binding_kind=? AND a.binding_id=? AND a.project_scope=? AND a.policy_epoch=? AND a.grant_id IS ? AND a.grant_revision IS ? AND ?>=p.issued_at AND ?<p.expires_at)`, *m.Preview, m.Operation, m.CoreID, m.Principal, m.BindingKind, m.BindingID, m.Project, m.Epoch, m.GrantID, m.GrantRevision, m.Admitted, m.Admitted)
	}
	return m, err
}

func (c *erasureBasisSoloCapture) readCommandStep(id string, step int64) (erasureBasisSoloStepMetadata, error) {
	var m erasureBasisSoloStepMetadata
	if step < 1 {
		return m, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(previous_digest AS BLOB))),0)<=64 AND max(length(CAST(step_digest AS BLOB)))=64 AND max(length(CAST(state AS BLOB)))<=18 AND max(length(CAST(postcondition_payload_id AS BLOB)))=36 AND max(length(CAST(result_payload_id AS BLOB)))=36 FROM solo_command_steps WHERE command_id=? AND step=?`, id, step)
	if err != nil {
		return m, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT command_id,step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? AND step=?`, id, step).Scan(&m.CommandID, &m.Step, &m.Previous, &m.Digest, &m.State, &m.Cursor, &m.Epoch, &m.PostID, &m.ResultID, &m.At)
	if err != nil {
		return m, err
	}
	if m.Cursor < 1 || m.Epoch < 1 || m.At < 1 || !validSHA256(m.Digest) || !slices.Contains([]string{"accepted", "barrier_committed", "running", "suspended", "recovery_required", "complete", "failed"}, m.State) || (step == 1) != (m.Previous == nil) || (m.Previous != nil && !validSHA256(*m.Previous)) {
		return m, errErasureBasisSolo
	}
	v := soloWithdrawalRetainedStep{soloWithdrawalCommandStep: soloWithdrawalCommandStep{Number: m.Step, Cursor: m.Cursor, Epoch: m.Epoch, At: m.At, Digest: m.Digest, State: m.State, PostID: m.PostID, ResultID: m.ResultID}}
	if m.Previous != nil {
		v.Previous = sql.NullString{String: *m.Previous, Valid: true}
	}
	if soloWithdrawalStepDigest(id, v) != m.Digest {
		return m, errErasureBasisSolo
	}
	return m, nil
}
func (c *erasureBasisSoloCapture) commandStep(id string, step int64) (erasureBasisSoloStepMetadata, error) {
	m, err := c.readCommandStep(id, step)
	if err != nil {
		return m, err
	}
	a, err := c.command(id)
	if err != nil {
		return m, err
	}
	if m.At < a.Admitted {
		return m, errErasureBasisSolo
	}
	if step == 1 {
		if m.Cursor != 1 || m.Epoch != a.Epoch {
			return m, errErasureBasisSolo
		}
	} else {
		p, e := c.readCommandStep(id, step-1)
		if e != nil {
			return m, e
		}
		if *m.Previous != p.Digest || p.State == "complete" || p.State == "failed" || m.Cursor < p.Cursor || m.Cursor-p.Cursor > 16 || m.At < p.At {
			return m, errErasureBasisSolo
		}
		if slices.Contains([]string{"withdraw.apply", "rebuild.apply", "restore.apply"}, a.Operation) && (m.Epoch < p.Epoch || (p.State == "accepted" && !slices.Contains([]string{"barrier_committed", "suspended", "recovery_required", "failed"}, m.State)) || (slices.Contains([]string{"suspended", "recovery_required"}, p.State) && !slices.Contains([]string{"barrier_committed", "running", "suspended", "recovery_required", "failed"}, m.State))) {
			return m, errErasureBasisSolo
		}
	}
	if err = c.payload(m.PostID, a.owner(), m.Epoch, 0); err == nil {
		err = c.payload(m.ResultID, a.owner(), m.Epoch, 0)
	}
	if err == nil && slices.Contains([]string{"withdraw.apply", "rebuild.apply", "restore.apply"}, a.Operation) {
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_preview_seals WHERE preview_id=? AND ?>=1 AND ?<=manifest_count+1 AND (?<>'complete' OR ?=manifest_count+1)) AND NOT EXISTS(SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND e.ordinal<? AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r WHERE r.command_id=? AND r.effect_ordinal=e.ordinal))`, a.Preview, m.Cursor, m.Cursor, m.State, m.Cursor, a.Preview, m.Cursor, id)
		if err == nil && step == 1 && m.State != "accepted" {
			err = errErasureBasisSolo
		}
		if err == nil && slices.Contains([]string{"running", "complete"}, m.State) {
			err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND step<? AND state='barrier_committed')`, id, step)
		}
		if err == nil && a.Operation == "withdraw.apply" && m.State == "barrier_committed" {
			err = c.bounds(`SELECT NOT EXISTS(SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND (NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision) OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support' AND NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=s.target_ref_id AND b.revision=s.revision))))`, a.Preview, id, id)
		}
	}
	return m, err
}

type erasureBasisSoloSessionMetadata struct {
	SessionID   string  `json:"session_id"`
	CoreID      string  `json:"core_id"`
	Principal   string  `json:"principal"`
	BindingKind string  `json:"binding_kind"`
	BindingID   string  `json:"binding_id"`
	Project     string  `json:"project_scope"`
	Label       *string `json:"label_payload_id"`
	Created     int64   `json:"created_at"`
}

type erasureBasisSoloAdmissionMetadata struct {
	AdmissionID   string  `json:"admission_id"`
	SessionID     string  `json:"session_id"`
	Ordinal       int64   `json:"ordinal"`
	OriginKind    string  `json:"origin_kind"`
	OriginID      string  `json:"origin_id"`
	PayloadID     string  `json:"origin_payload_id"`
	GrantID       *string `json:"grant_id"`
	GrantRevision *int64  `json:"grant_revision"`
	Epoch         int64   `json:"policy_epoch"`
	Scope         string  `json:"source_scope"`
	Admitted      int64   `json:"admitted_at"`
	Digest        string  `json:"consumers_digest"`
}

type erasureBasisSoloConsumerMetadata struct {
	AdmissionID string  `json:"admission_id"`
	Consumer    string  `json:"consumer"`
	Parent      *string `json:"parent_consumer"`
	Digest      string  `json:"work_digest"`
}

type erasureBasisSoloSealMetadata struct {
	AdmissionID string `json:"admission_id"`
	Count       int64  `json:"root_consumer_count"`
	Digest      string `json:"consumers_digest"`
}

type erasureBasisSoloCompletionMetadata struct {
	AdmissionID string `json:"admission_id"`
	Consumer    string `json:"consumer"`
	Digest      string `json:"work_digest"`
	PayloadID   string `json:"result_payload_id"`
	Completed   int64  `json:"completed_at"`
}

type erasureBasisSoloPhaseMetadata struct {
	SessionID string  `json:"session_id"`
	Revision  int64   `json:"revision"`
	Phase     string  `json:"phase"`
	Cutoff    *int64  `json:"admission_cutoff"`
	Count     *int64  `json:"effect_count"`
	Digest    *string `json:"effects_digest"`
	Occurred  int64   `json:"occurred_at"`
	CommandID string  `json:"command_id"`
}

// Read-only native capture, not an operation replay or an authority grant. Each
// child points to its retained parent: no lifetime admissions/consumers/effects
// list is materialized in a session fact. The publisher owns reverse discovery.
func captureErasureBasisSoloUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains(erasureBasisSoloFamilies, family) {
		return zero, errErasureBasisSolo
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	id := parts[0].(string)
	if family != "solo_historical_authority" && domain.ValidateSoloID(id) != nil {
		return zero, errErasureBasisSolo
	}
	c := erasureBasisSoloCapture{ctx: ctx, tx: tx, fact: erasureBasisSourceFact{Family: family, NativeKey: nativeKey, NativeRevision: 1, Relations: []erasureBasisSourceRelation{}}}
	var metadata any
	switch family {
	case "solo_session_effects", "solo_effect_sources", "solo_effect_seals":
		metadata, err = c.captureEffect(family, id, parts)
	case "solo_previews", "solo_preview_effects", "solo_preview_seals":
		metadata, err = c.capturePreview(family, id, parts)
	case "solo_compensation_receipts", "solo_support_barriers", "solo_integrity_jobs", "solo_integrity_steps", "solo_restore_dispositions", "solo_historical_authority":
		metadata, err = c.captureControl(family, id, parts)
	case "solo_commands", "solo_command_initial_steps":
		var m erasureBasisSoloCommandMetadata
		m, err = c.command(id)
		metadata = m
		if family == "solo_command_initial_steps" {
			metadata = struct {
				CommandID string `json:"command_id"`
				Step      int64  `json:"step"`
			}{id, 1}
			if err == nil {
				err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_command_initial_steps WHERE command_id=? AND step=1) AND EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND step=1)`, id, id)
			}
			if err == nil {
				err = c.relation("command", "solo_commands", 1, id)
			}
			if err == nil {
				err = c.relation("initial", "solo_command_steps", 1, id, int64(1))
			}
		} else if err == nil {
			err = c.relation("request", "solo_payloads", 1, m.PayloadID)
			if err == nil {
				err = c.relation("initial", "solo_command_initial_steps", 1, id)
			}
			if err == nil && m.GrantID != nil {
				err = c.relation("grant", "client_grants", *m.GrantRevision, *m.GrantID)
			}
			if err == nil && m.Preview != nil {
				err = c.relation("preview", "solo_previews", 1, *m.Preview)
			}
		}
	case "solo_command_steps":
		var m erasureBasisSoloStepMetadata
		m, err = c.commandStep(id, parts[1].(int64))
		metadata, c.fact.NativeRevision = m, m.Step
		if err == nil {
			err = c.relation("command", "solo_commands", 1, id)
		}
		if err == nil {
			err = c.relation("postcondition", "solo_payloads", 1, m.PostID)
		}
		if err == nil {
			err = c.relation("result", "solo_payloads", 1, m.ResultID)
		}
		if err == nil && m.Step > 1 {
			err = c.relation("previous", "solo_command_steps", m.Step-1, id, m.Step-1)
		}
	case "solo_sessions":
		var m erasureBasisSoloSessionMetadata
		m, err = c.session(id)
		metadata = m
		if err == nil && m.Label != nil {
			err = c.relation("label", "solo_payloads", 1, *m.Label)
		}
		if err == nil {
			err = c.relation("core", "core_metadata", 0, int64(1))
		}
	case "solo_session_admissions", "solo_session_admission_seals":
		var m erasureBasisSoloAdmissionMetadata
		var seal erasureBasisSoloSealMetadata
		m, seal, err = c.admission(id)
		if family == "solo_session_admission_seals" {
			metadata = seal
			if err == nil {
				err = c.relation("admission", "solo_session_admissions", 1, id)
			}
		} else {
			metadata = m
			if err == nil {
				err = c.relation("session", "solo_sessions", 1, m.SessionID)
			}
			if err == nil {
				err = c.relation("origin", "solo_payloads", 1, m.PayloadID)
			}
			if err == nil {
				err = c.relation("seal", "solo_session_admission_seals", 1, id)
			}
			if err == nil && m.GrantID != nil {
				err = c.relation("grant", "client_grants", *m.GrantRevision, *m.GrantID)
			}
			if err == nil && m.OriginKind == "intake" {
				err = c.relation("intake", "intake_events", 1, m.OriginID)
			}
		}
	case "solo_session_consumers", "solo_session_consumer_receipts":
		name := parts[1].(string)
		var m erasureBasisSoloConsumerMetadata
		m, err = c.consumer(id, name)
		metadata = m
		if err == nil {
			err = c.relation("admission", "solo_session_admissions", 1, id)
		}
		if err == nil && m.Parent != nil {
			err = c.relation("parent", "solo_session_consumers", 1, id, *m.Parent)
		}
		if family == "solo_session_consumer_receipts" && err == nil {
			var r erasureBasisSoloCompletionMetadata
			err = c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(consumer AS BLOB))),0)<=128 AND coalesce(max(length(CAST(work_digest AS BLOB))),0)=64 AND coalesce(max(length(CAST(result_payload_id AS BLOB))),0)=36 FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer=?`, id, name)
			if err == nil {
				err = tx.QueryRowContext(ctx, `SELECT admission_id,consumer,work_digest,result_payload_id,completed_at FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer=?`, id, name).Scan(&r.AdmissionID, &r.Consumer, &r.Digest, &r.PayloadID, &r.Completed)
			}
			var a erasureBasisSoloAdmissionMetadata
			var s erasureBasisSoloSessionMetadata
			if err == nil {
				a, _, err = c.admission(id)
			}
			if err == nil {
				s, err = c.session(a.SessionID)
			}
			if err == nil && (r.Digest != m.Digest || r.Completed < a.Admitted) {
				err = errErasureBasisSolo
			}
			if err == nil {
				err = c.payload(r.PayloadID, s, a.Epoch, 0)
			}
			metadata = r
			if err == nil {
				err = c.relation("consumer", "solo_session_consumers", 1, id, name)
			}
			if err == nil {
				err = c.relation("result", "solo_payloads", 1, r.PayloadID)
			}
		}
	case "solo_session_phases":
		revision := parts[1].(int64)
		var m erasureBasisSoloPhaseMetadata
		m, err = c.phase(id, revision)
		metadata, c.fact.NativeRevision = m, revision
		if err == nil {
			err = c.relation("session", "solo_sessions", 1, id)
		}
		if err == nil {
			err = c.relation("command", "solo_commands", 1, m.CommandID)
		}
		if err == nil && revision > 1 {
			err = c.relation("previous", "solo_session_phases", revision-1, id, revision-1)
		}
	default:
		err = errErasureBasisSolo
	}
	if err != nil {
		return zero, err
	}
	c.fact.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	c.fact.MetadataHash = knowledgeHash(c.fact.Metadata)
	return c.fact, nil
}

type erasureBasisSoloCapture struct {
	ctx  context.Context
	tx   erasureBasisReader
	fact erasureBasisSourceFact
}

func (c *erasureBasisSoloCapture) bounds(query string, args ...any) error {
	var ok bool
	if err := c.tx.QueryRowContext(c.ctx, query, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errErasureBasisSolo
	}
	return nil
}
func (c *erasureBasisSoloCapture) relation(predicate, family string, revision int64, parts ...any) error {
	r, err := erasureBasisRelation(c.ctx, predicate, family, revision, parts...)
	if err == nil {
		c.fact.Relations = append(c.fact.Relations, r)
	}
	return err
}

func (c *erasureBasisSoloCapture) session(id string) (erasureBasisSoloSessionMetadata, error) {
	var m erasureBasisSoloSessionMetadata
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(core_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(principal AS BLOB))),0) BETWEEN 1 AND 512 AND coalesce(max(length(CAST(binding_kind AS BLOB))),0)<=6 AND coalesce(max(length(CAST(binding_id AS BLOB))),0) BETWEEN 1 AND 128 AND coalesce(max(length(CAST(project_scope AS BLOB))),0)<=520 AND coalesce(max(length(CAST(label_payload_id AS BLOB))),0)<=36 FROM solo_sessions WHERE session_id=?`, id)
	if err != nil {
		return m, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT session_id,core_id,principal,binding_kind,binding_id,project_scope,label_payload_id,created_at FROM solo_sessions WHERE session_id=?`, id).Scan(&m.SessionID, &m.CoreID, &m.Principal, &m.BindingKind, &m.BindingID, &m.Project, &m.Label, &m.Created)
	if err != nil {
		return m, err
	}
	if domain.ValidateSoloID(m.CoreID) != nil || !scopepolicy.Text(m.Principal) || !scopepolicy.Text(m.BindingID) || !scopepolicy.ScopeID(m.Project) || !strings.HasPrefix(m.Project, "project:") || m.Created < 1 || (m.BindingKind != "local" && m.BindingKind != "client") {
		return m, errErasureBasisSolo
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM core_metadata WHERE core_id=?)`, m.CoreID)
	if err == nil && m.Label != nil {
		err = c.payload(*m.Label, m, 0, m.Created)
	}
	return m, err
}

// Parent ownership metadata is scalar-bounded before erasureBasisReaderSoloPayloadMetadata's
// bounded 256-source walk. No content column is hydrated, including after GC.
func (c *erasureBasisSoloCapture) payload(id string, s erasureBasisSoloSessionMetadata, epoch, at int64) error {
	if domain.ValidateSoloID(id) != nil {
		return errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(core_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(principal AS BLOB))),0)<=512 AND coalesce(max(length(CAST(project_scope AS BLOB))),0)<=520 AND coalesce(max(length(CAST(payload_state AS BLOB))),0)<=16 AND coalesce(max(length(CAST(content_digest AS BLOB))),0)=64 FROM solo_payloads WHERE payload_id=?`, id)
	if err != nil {
		return err
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND coalesce(length(CAST(content AS BLOB)),0)<=262144) AND EXISTS(SELECT 1 FROM solo_payload_seals WHERE payload_id=? AND length(CAST(sources_digest AS BLOB))=64 AND source_count BETWEEN 0 AND 256)`, id, id)
	if err != nil {
		return err
	}
	// Source/target metadata are bounded before the existing native reader.
	err = c.bounds(`SELECT NOT EXISTS(SELECT 1 FROM solo_payload_sources x LEFT JOIN solo_targets t ON t.target_ref_id=x.target_ref_id WHERE x.payload_id=? AND (length(CAST(x.target_ref_id AS BLOB))<>36 OR length(CAST(x.role AS BLOB))>7 OR t.target_ref_id IS NULL OR length(CAST(t.target_kind AS BLOB))>32 OR length(CAST(coalesce(t.target_id,'') AS BLOB))>36 OR length(CAST(coalesce(t.project_scope,'') AS BLOB))>520 OR length(CAST(coalesce(t.state_kind,'') AS BLOB))>32 OR length(CAST(coalesce(t.entity_id,'') AS BLOB))>512)) AND (SELECT count(*) FROM solo_payload_sources WHERE payload_id=?)<=256`, id, id)
	if err != nil {
		return err
	}
	p, _, err := erasureBasisReaderSoloPayloadMetadata(c.ctx, c.tx, id)
	if err != nil {
		return err
	}
	if p.Core != s.CoreID || p.Principal != s.Principal || p.Project != s.Project || (epoch > 0 && p.Epoch != epoch) || (at > 0 && p.At != at) {
		return errErasureBasisSolo
	}
	return nil
}

func (c *erasureBasisSoloCapture) admission(id string) (erasureBasisSoloAdmissionMetadata, erasureBasisSoloSealMetadata, error) {
	var m erasureBasisSoloAdmissionMetadata
	var seal erasureBasisSoloSealMetadata
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(session_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(origin_kind AS BLOB))),0)<=6 AND coalesce(max(length(CAST(origin_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(origin_payload_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(grant_id AS BLOB))),0)<=36 AND coalesce(max(length(CAST(source_scope AS BLOB))),0)<=520 AND coalesce(max(length(CAST(consumers_digest AS BLOB))),0)=64 FROM solo_session_admissions WHERE admission_id=?`, id)
	if err == nil {
		err = c.tx.QueryRowContext(c.ctx, `SELECT admission_id,session_id,ordinal,origin_kind,origin_id,origin_payload_id,grant_id,grant_revision,policy_epoch,source_scope,admitted_at,consumers_digest FROM solo_session_admissions WHERE admission_id=?`, id).Scan(&m.AdmissionID, &m.SessionID, &m.Ordinal, &m.OriginKind, &m.OriginID, &m.PayloadID, &m.GrantID, &m.GrantRevision, &m.Epoch, &m.Scope, &m.Admitted, &m.Digest)
	}
	if err != nil {
		return m, seal, err
	}
	if domain.ValidateSoloID(m.SessionID) != nil || domain.ValidateSoloID(m.OriginID) != nil || m.Ordinal < 1 || m.Epoch < 1 || m.Admitted < 1 || !validSHA256(m.Digest) {
		return m, seal, errErasureBasisSolo
	}
	s, err := c.session(m.SessionID)
	if err != nil {
		return m, seal, err
	}
	if m.Scope != s.Project || (m.GrantID == nil) != (m.GrantRevision == nil) {
		return m, seal, errErasureBasisSolo
	}
	if s.BindingKind == "local" {
		if m.GrantID != nil {
			return m, seal, errErasureBasisSolo
		}
	} else {
		if m.GrantID == nil || domain.ValidateSoloID(*m.GrantID) != nil || *m.GrantRevision < 1 {
			return m, seal, errErasureBasisSolo
		}
		// Original issuance windows are mutable on renewal. Capture the retained
		// revision/epoch, never substitute the current window for historical Resolve.
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM client_grants WHERE grant_id=? AND owner_principal=? AND client_id=? AND project_scope=? AND revision>=? AND policy_epoch>=?)`, *m.GrantID, s.Principal, s.BindingID, s.Project, *m.GrantRevision, m.Epoch)
		if err != nil {
			return m, seal, err
		}
	}
	err = c.payload(m.PayloadID, s, m.Epoch, m.Admitted)
	if err != nil {
		return m, seal, err
	}
	var roots []soloConsumerRoot
	switch m.OriginKind {
	case "intake":
		if m.GrantID != nil {
			err = c.bounds(`SELECT EXISTS(SELECT 1 FROM client_attribution WHERE receipt_id=? AND grant_id=? AND grant_revision=? AND client_id=? AND owner_principal=? AND project_scope=? AND admitted_at=?)`, m.OriginID, *m.GrantID, *m.GrantRevision, s.BindingID, s.Principal, s.Project, m.Admitted)
			if err != nil {
				return m, seal, err
			}
		}
		var fingerprint string
		var observed int64
		err = c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(fingerprint AS BLOB))),0)=64 FROM intake_events WHERE receipt_id=?`, m.OriginID)
		if err == nil {
			err = c.tx.QueryRowContext(c.ctx, `SELECT fingerprint,observed_at FROM intake_events WHERE receipt_id=?`, m.OriginID).Scan(&fingerprint, &observed)
		}
		if err == nil && (!validSHA256(fingerprint) || observed != m.Admitted) {
			err = errErasureBasisSolo
		}
		if err == nil {
			roots, _, err = soloIntakeRoots(m.OriginID, fingerprint)
		}
		if err == nil {
			err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payload_seals WHERE payload_id=? AND source_count=0 AND sources_digest=?) AND NOT EXISTS(SELECT 1 FROM solo_payload_sources WHERE payload_id=?)`, m.PayloadID, soloDigest([]byte("[]")), m.PayloadID)
		}
		if err == nil {
			err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads p JOIN intake_events i ON i.receipt_id=? WHERE p.payload_id=? AND (p.payload_state='receipt_redacted' OR (json_valid(p.content) AND json_extract(p.content,'$.value.kind')='intake' AND json_extract(p.content,'$.value.receipt_id')=i.receipt_id AND json_extract(p.content,'$.value.source_namespace')=i.source_namespace AND json_extract(p.content,'$.value.fingerprint')=i.fingerprint)))`, m.OriginID, m.PayloadID)
		}
	case "direct":
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND (payload_state='receipt_redacted' OR (json_valid(content) AND json_extract(content,'$.value.kind')='direct' AND json_extract(content,'$.value.origin_id')=? AND json_type(content,'$.value.act') IS NOT NULL AND json_type(content,'$.value.act')<>'null')))`, m.PayloadID, m.OriginID)
		if err != nil {
			return m, seal, err
		}
		var digest string
		err = c.tx.QueryRowContext(c.ctx, `SELECT content_digest FROM solo_payloads WHERE payload_id=?`, m.PayloadID).Scan(&digest)
		if err == nil {
			raw, _ := json.Marshal([]string{"solo-direct-work/v1", m.OriginID, digest, "direct"})
			roots = []soloConsumerRoot{{Consumer: "direct", Digest: soloDigest(raw)}}
		}
	default:
		err = errErasureBasisSolo
	}
	if err != nil {
		return m, seal, err
	}
	raw, _ := json.Marshal(roots)
	if soloDigest(raw) != m.Digest {
		return m, seal, errErasureBasisSolo
	}
	err = c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(consumers_digest AS BLOB))),0)=64 FROM solo_session_admission_seals WHERE admission_id=?`, id)
	if err == nil {
		err = c.tx.QueryRowContext(c.ctx, `SELECT admission_id,root_consumer_count,consumers_digest FROM solo_session_admission_seals WHERE admission_id=?`, id).Scan(&seal.AdmissionID, &seal.Count, &seal.Digest)
	}
	if err == nil && (seal.Count != int64(len(roots)) || seal.Digest != m.Digest) {
		err = errErasureBasisSolo
	}
	if err == nil {
		err = c.bounds(`SELECT (SELECT count(*) FROM solo_session_consumers WHERE admission_id=? AND parent_consumer IS NULL)=?`, id, len(roots))
	}
	for _, root := range roots {
		if err != nil {
			break
		}
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_session_consumers WHERE admission_id=? AND consumer=? AND parent_consumer IS NULL AND work_digest=?)`, id, root.Consumer, root.Digest)
	}
	return m, seal, err
}

func (c *erasureBasisSoloCapture) consumerRow(id, name string) (erasureBasisSoloConsumerMetadata, error) {
	var m erasureBasisSoloConsumerMetadata
	if !scopepolicy.Text(name) || len(name) > 128 {
		return m, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(consumer AS BLOB))),0)<=128 AND coalesce(max(length(CAST(parent_consumer AS BLOB))),0)<=128 AND coalesce(max(length(CAST(work_digest AS BLOB))),0)=64 FROM solo_session_consumers WHERE admission_id=? AND consumer=?`, id, name)
	if err == nil {
		err = c.tx.QueryRowContext(c.ctx, `SELECT admission_id,consumer,parent_consumer,work_digest FROM solo_session_consumers WHERE admission_id=? AND consumer=?`, id, name).Scan(&m.AdmissionID, &m.Consumer, &m.Parent, &m.Digest)
	}
	if err == nil && (!validSHA256(m.Digest) || (m.Parent != nil && (!scopepolicy.Text(*m.Parent) || len(*m.Parent) > 128 || *m.Parent == name))) {
		err = errErasureBasisSolo
	}
	return m, err
}
func (c *erasureBasisSoloCapture) consumer(id, name string) (erasureBasisSoloConsumerMetadata, error) {
	m, err := c.consumerRow(id, name)
	if err != nil {
		return m, err
	}
	if _, _, err = c.admission(id); err != nil {
		return m, err
	}
	next := func(name string) (string, error) {
		if name == "" {
			return "", nil
		}
		p, e := c.consumerRow(id, name)
		if e != nil {
			return "", e
		}
		if p.Parent == nil {
			return "", nil
		}
		return *p.Parent, nil
	}
	slow, fast := name, name
	for fast != "" {
		if err = c.ctx.Err(); err != nil {
			return m, err
		}
		slow, err = next(slow)
		if err != nil {
			return m, err
		}
		fast, err = next(fast)
		if err != nil {
			return m, err
		}
		fast, err = next(fast)
		if err != nil {
			return m, err
		}
		if fast != "" && slow == fast {
			return m, errErasureBasisSolo
		}
	}
	return m, nil
}

func (c *erasureBasisSoloCapture) phase(id string, revision int64) (erasureBasisSoloPhaseMetadata, error) {
	var m erasureBasisSoloPhaseMetadata
	if revision < 1 || revision > 3 {
		return m, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(phase AS BLOB))),0)<=7 AND coalesce(max(length(CAST(effects_digest AS BLOB))),0)<=64 AND coalesce(max(length(CAST(command_id AS BLOB))),0)=36 FROM solo_session_phases WHERE session_id=? AND revision=?`, id, revision)
	if err == nil {
		err = c.tx.QueryRowContext(c.ctx, `SELECT session_id,revision,phase,admission_cutoff,effect_count,effects_digest,occurred_at,command_id FROM solo_session_phases WHERE session_id=? AND revision=?`, id, revision).Scan(&m.SessionID, &m.Revision, &m.Phase, &m.Cutoff, &m.Count, &m.Digest, &m.Occurred, &m.CommandID)
	}
	if err != nil {
		return m, err
	}
	s, err := c.session(id)
	if err != nil {
		return m, err
	}
	if domain.ValidateSoloID(m.CommandID) != nil || m.Occurred < s.Created || m.Phase != []string{"active", "sealing", "sealed"}[revision-1] {
		return m, errErasureBasisSolo
	}
	operation := "session.seal"
	if revision == 1 {
		operation = "session.begin"
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_commands WHERE command_id=? AND operation=? AND core_id=? AND principal=? AND binding_kind=? AND binding_id=? AND project_scope=? AND admitted_at<=?)`, m.CommandID, operation, s.CoreID, s.Principal, s.BindingKind, s.BindingID, s.Project, m.Occurred)
	if err != nil {
		return m, err
	}
	if revision == 1 {
		if m.Cutoff != nil || m.Count != nil || m.Digest != nil {
			return m, errErasureBasisSolo
		}
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_commands WHERE command_id=? AND admitted_at=?)`, m.CommandID, m.Occurred)
	} else {
		if m.Cutoff == nil || *m.Cutoff < 0 {
			return m, errErasureBasisSolo
		}
		var p erasureBasisSoloPhaseMetadata
		p, err = c.phase(id, revision-1)
		if err != nil {
			return m, err
		}
		if m.Occurred < p.Occurred {
			return m, errErasureBasisSolo
		}
		if revision == 2 {
			if m.Count != nil || m.Digest != nil {
				return m, errErasureBasisSolo
			}
			err = c.bounds(`SELECT (SELECT count(*) FROM solo_session_admissions WHERE session_id=?)=? AND (SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=?)=? AND EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND step=1 AND occurred_at=?)`, id, *m.Cutoff, id, *m.Cutoff, m.CommandID, m.Occurred)
		} else {
			if m.Count == nil || *m.Count < 0 || m.Digest == nil || !validSHA256(*m.Digest) || p.Cutoff == nil || *m.Cutoff != *p.Cutoff {
				return m, errErasureBasisSolo
			}
			err = c.bounds(`SELECT (SELECT count(*) FROM solo_session_effects WHERE session_id=?)=? AND NOT EXISTS(SELECT 1 FROM solo_session_admissions a JOIN solo_session_consumers x USING(admission_id) WHERE a.session_id=? AND NOT EXISTS(SELECT 1 FROM solo_session_consumer_receipts r WHERE r.admission_id=x.admission_id AND r.consumer=x.consumer)) AND EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND state='complete' AND occurred_at=?)`, id, *m.Count, id, m.CommandID, m.Occurred)
		}
	}
	return m, err
}

type erasureBasisSoloEffectMetadata struct {
	Session        string  `json:"session_id"`
	Ordinal        int64   `json:"ordinal"`
	Admission      string  `json:"admission_id"`
	Consumer       string  `json:"consumer"`
	Kind           string  `json:"effect_kind"`
	Target         string  `json:"target_ref_id"`
	Revision       int64   `json:"target_revision"`
	OriginKind     string  `json:"origin_kind"`
	OriginID       string  `json:"origin_id"`
	OriginRevision int64   `json:"origin_revision"`
	Fields         string  `json:"exact_fields_payload_id"`
	Before         *string `json:"before_payload_id"`
	After          string  `json:"after_payload_id"`
	BeforeDigest   *string `json:"before_digest"`
	AfterDigest    string  `json:"after_digest"`
}
type erasureBasisSoloEffectSealMetadata struct {
	Session string `json:"session_id"`
	Ordinal int64  `json:"ordinal"`
	Count   int64  `json:"source_count"`
	Digest  string `json:"sources_digest"`
}
type erasureBasisSoloEffectSourceMetadata struct {
	Session  string `json:"session_id"`
	Ordinal  int64  `json:"ordinal"`
	Target   string `json:"target_ref_id"`
	Revision int64  `json:"revision"`
	Role     string `json:"role"`
}

func (c *erasureBasisSoloCapture) target(id string) error {
	if domain.ValidateSoloID(id) != nil {
		return errErasureBasisSolo
	}
	if err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(target_kind AS BLOB)))<=15 AND coalesce(max(length(CAST(target_id AS BLOB))),0)<=36 AND coalesce(max(length(CAST(project_scope AS BLOB))),0)<=520 AND coalesce(max(length(CAST(state_kind AS BLOB))),0)<=10 AND coalesce(max(length(CAST(entity_id AS BLOB))),0)<=256 FROM solo_targets WHERE target_ref_id=?`, id); err != nil {
		return err
	}
	var t domain.SoloTarget
	var target, project, kind, entity sql.NullString
	if err := c.tx.QueryRowContext(c.ctx, `SELECT target_kind,target_id,project_scope,state_kind,entity_id FROM solo_targets WHERE target_ref_id=?`, id).Scan(&t.Kind, &target, &project, &kind, &entity); err != nil {
		return err
	}
	t.ID, t.ProjectScope, t.StateKind, t.EntityID = target.String, project.String, kind.String, entity.String
	if t.Kind == "state" {
		if target.Valid || !project.Valid || !kind.Valid || !entity.Valid {
			return errErasureBasisSolo
		}
	} else if !target.Valid || project.Valid || kind.Valid || entity.Valid {
		return errErasureBasisSolo
	}
	return t.Validate()
}
func (c *erasureBasisSoloCapture) effect(id string, n int64) (erasureBasisSoloEffectMetadata, erasureBasisSoloEffectSealMetadata, error) {
	var m erasureBasisSoloEffectMetadata
	var z erasureBasisSoloEffectSealMetadata
	if n < 1 {
		return m, z, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(admission_id AS BLOB)))=36 AND max(length(CAST(consumer AS BLOB))) BETWEEN 1 AND 128 AND max(length(CAST(effect_kind AS BLOB)))<=7 AND max(length(CAST(target_ref_id AS BLOB)))=36 AND max(length(CAST(origin_kind AS BLOB)))<=6 AND max(length(CAST(origin_id AS BLOB)))=36 AND max(length(CAST(exact_fields_payload_id AS BLOB)))=36 AND coalesce(max(length(CAST(before_payload_id AS BLOB))),0)<=36 AND max(length(CAST(after_payload_id AS BLOB)))=36 AND coalesce(max(length(CAST(before_digest AS BLOB))),0)<=64 AND max(length(CAST(after_digest AS BLOB)))=64 FROM solo_session_effects WHERE session_id=? AND ordinal=?`, id, n)
	if err != nil {
		return m, z, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT session_id,ordinal,admission_id,consumer,effect_kind,target_ref_id,target_revision,origin_kind,origin_id,origin_revision,exact_fields_payload_id,before_payload_id,after_payload_id,before_digest,after_digest FROM solo_session_effects WHERE session_id=? AND ordinal=?`, id, n).Scan(&m.Session, &m.Ordinal, &m.Admission, &m.Consumer, &m.Kind, &m.Target, &m.Revision, &m.OriginKind, &m.OriginID, &m.OriginRevision, &m.Fields, &m.Before, &m.After, &m.BeforeDigest, &m.AfterDigest)
	if err != nil {
		return m, z, err
	}
	if m.Revision < 1 || m.OriginRevision < 1 || !slices.Contains([]string{"field", "create", "edge", "state", "support"}, m.Kind) || !validSHA256(m.AfterDigest) || (m.Before == nil) != (m.BeforeDigest == nil) || (m.Before == nil && m.Kind != "create") || (m.BeforeDigest != nil && !validSHA256(*m.BeforeDigest)) {
		return m, z, errErasureBasisSolo
	}
	a, _, err := c.admission(m.Admission)
	if err != nil {
		return m, z, err
	}
	if a.SessionID != id || a.OriginKind != m.OriginKind || a.OriginID != m.OriginID {
		return m, z, errErasureBasisSolo
	}
	if _, err = c.consumer(m.Admission, m.Consumer); err != nil {
		return m, z, err
	}
	s, err := c.session(id)
	if err != nil {
		return m, z, err
	}
	if err = c.target(m.Target); err != nil {
		return m, z, err
	}
	for _, p := range []string{m.Fields, m.After} {
		if err = c.payload(p, s, a.Epoch, 0); err != nil {
			return m, z, err
		}
	}
	if m.Before != nil {
		if err = c.payload(*m.Before, s, a.Epoch, 0); err != nil {
			return m, z, err
		}
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND content_digest=?) AND (? IS NULL OR EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND content_digest=?)) AND (?=1 OR EXISTS(SELECT 1 FROM solo_session_effects WHERE session_id=? AND ordinal=?-1))`, m.After, m.AfterDigest, m.Before, m.Before, m.BeforeDigest, n, id, n)
	if err != nil {
		return m, z, err
	}
	if err = c.bounds(`SELECT count(*)=1 AND max(source_count) BETWEEN 0 AND 768 AND max(length(CAST(sources_digest AS BLOB)))=64 FROM solo_effect_seals WHERE session_id=? AND ordinal=?`, id, n); err != nil {
		return m, z, err
	}
	if err = c.tx.QueryRowContext(c.ctx, `SELECT session_id,ordinal,source_count,sources_digest FROM solo_effect_seals WHERE session_id=? AND ordinal=?`, id, n).Scan(&z.Session, &z.Ordinal, &z.Count, &z.Digest); err != nil {
		return m, z, err
	}
	if !validSHA256(z.Digest) {
		return m, z, errErasureBasisSolo
	}
	err = c.bounds(`SELECT (SELECT count(*) FROM solo_effect_sources WHERE session_id=?1 AND ordinal=?2)=?3 AND NOT EXISTS(SELECT 1 FROM solo_effect_sources x WHERE x.session_id=?1 AND x.ordinal=?2 AND (length(CAST(x.target_ref_id AS BLOB))<>36 OR x.revision<1 OR x.role NOT IN('privacy','support') OR NOT EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id IN(?4,?5,?6) AND s.target_ref_id=x.target_ref_id AND s.revision=x.revision AND s.role=x.role))) AND NOT EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id IN(?4,?5,?6) AND NOT EXISTS(SELECT 1 FROM solo_effect_sources x WHERE x.session_id=?1 AND x.ordinal=?2 AND x.target_ref_id=s.target_ref_id AND x.revision=s.revision AND x.role=s.role))`, id, n, z.Count, m.Fields, m.Before, m.After)
	if err != nil {
		return m, z, err
	}
	rows, err := c.tx.QueryContext(c.ctx, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role`, id, n)
	if err != nil {
		return m, z, err
	}
	sources := make([]soloPayloadSource, 0, int(z.Count))
	for rows.Next() {
		var x soloPayloadSource
		if err = rows.Scan(&x.TargetRefID, &x.Revision, &x.Role); err != nil {
			break
		}
		if len(sources) >= 768 {
			err = errErasureBasisSolo
			break
		}
		sources = append(sources, x)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return m, z, err
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		return m, z, err
	}
	if int64(len(sources)) != z.Count || soloDigest(raw) != z.Digest {
		return m, z, errErasureBasisSolo
	}
	for _, x := range sources {
		if err = c.target(x.TargetRefID); err != nil {
			return m, z, err
		}
	}
	return m, z, nil
}
func (c *erasureBasisSoloCapture) captureEffect(family, id string, parts []any) (any, error) {
	n := parts[1].(int64)
	m, z, err := c.effect(id, n)
	if err != nil {
		return nil, err
	}
	if family == "solo_session_effects" {
		for _, r := range []struct {
			p, f string
			v    int64
			k    []any
		}{{"session", "solo_sessions", 1, []any{id}}, {"admission", "solo_session_admissions", 1, []any{m.Admission}}, {"consumer", "solo_session_consumers", 1, []any{m.Admission, m.Consumer}}, {"target", "solo_targets", 0, []any{m.Target}}, {"fields", "solo_payloads", 1, []any{m.Fields}}, {"after", "solo_payloads", 1, []any{m.After}}, {"seal", "solo_effect_seals", 1, []any{id, n}}} {
			if err = c.relation(r.p, r.f, r.v, r.k...); err != nil {
				return nil, err
			}
		}
		if m.Before != nil {
			err = c.relation("before", "solo_payloads", 1, *m.Before)
		}
		return m, err
	}
	if err = c.relation("effect", "solo_session_effects", 1, id, n); err != nil {
		return nil, err
	}
	if family == "solo_effect_seals" {
		return z, nil
	}
	x := erasureBasisSoloEffectSourceMetadata{id, n, parts[2].(string), parts[3].(int64), parts[4].(string)}
	if err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_effect_sources WHERE session_id=? AND ordinal=? AND target_ref_id=? AND revision=? AND role=?)`, id, n, x.Target, x.Revision, x.Role); err != nil {
		return nil, err
	}
	return x, c.relation("source", "solo_targets", 0, x.Target)
}

type erasureBasisSoloPreviewMetadata struct {
	ID       string `json:"preview_id"`
	Command  string `json:"command_id"`
	Kind     string `json:"kind"`
	Selector string `json:"selector_payload_id"`
	Witness  string `json:"witness_payload_id"`
	Digest   string `json:"witness_digest"`
	Issued   int64  `json:"issued_at"`
	Expires  int64  `json:"expires_at"`
}
type erasureBasisSoloPreviewEffectMetadata struct {
	ID          string  `json:"preview_id"`
	Ordinal     int64   `json:"ordinal"`
	Session     *string `json:"session_id"`
	Effect      *int64  `json:"session_effect_ordinal"`
	Target      string  `json:"target_ref_id"`
	Revision    int64   `json:"target_revision"`
	Head        int64   `json:"expected_head"`
	Kind        string  `json:"inverse_kind"`
	Disposition string  `json:"disposition"`
	Payload     string  `json:"payload_id"`
	Digest      string  `json:"payload_digest"`
}
type erasureBasisSoloPreviewSealMetadata struct {
	ID       string `json:"preview_id"`
	Count    int64  `json:"manifest_count"`
	Digest   string `json:"manifest_digest"`
	Frontier string `json:"dependency_frontier_digest"`
	Coverage string `json:"coverage_payload_id"`
}

func (c *erasureBasisSoloCapture) preview(id string) (erasureBasisSoloPreviewMetadata, erasureBasisSoloCommandMetadata, error) {
	var m erasureBasisSoloPreviewMetadata
	var a erasureBasisSoloCommandMetadata
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(command_id AS BLOB)))=36 AND max(length(CAST(kind AS BLOB)))<=10 AND max(length(CAST(selector_payload_id AS BLOB)))=36 AND max(length(CAST(witness_payload_id AS BLOB)))=36 AND max(length(CAST(witness_digest AS BLOB)))=64 FROM solo_previews WHERE preview_id=?`, id)
	if err != nil {
		return m, a, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT preview_id,command_id,kind,selector_payload_id,witness_payload_id,witness_digest,issued_at,expires_at FROM solo_previews WHERE preview_id=?`, id).Scan(&m.ID, &m.Command, &m.Kind, &m.Selector, &m.Witness, &m.Digest, &m.Issued, &m.Expires)
	if err != nil {
		return m, a, err
	}
	if !validSHA256(m.Digest) || m.Issued < 1 || m.Expires <= m.Issued || m.Expires-m.Issued > 300000000 {
		return m, a, errErasureBasisSolo
	}
	a, err = c.command(m.Command)
	if err != nil {
		return m, a, err
	}
	op := map[string]string{"withdrawal": "withdraw.preview", "repair": "rebuild.preview", "restore": "restore.preview"}[m.Kind]
	if op == "" || a.Operation != op || m.Issued < a.Admitted {
		return m, a, errErasureBasisSolo
	}
	for _, p := range []string{m.Selector, m.Witness} {
		if err = c.payload(p, a.owner(), a.Epoch, 0); err != nil {
			return m, a, err
		}
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND content_digest=?)`, m.Witness, m.Digest)
	return m, a, err
}
func (c *erasureBasisSoloCapture) previewEffect(id string, n int64) (erasureBasisSoloPreviewEffectMetadata, error) {
	var m erasureBasisSoloPreviewEffectMetadata
	if n < 1 {
		return m, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND coalesce(max(length(CAST(session_id AS BLOB))),0)<=36 AND max(length(CAST(target_ref_id AS BLOB)))=36 AND max(length(CAST(inverse_kind AS BLOB)))<=12 AND max(length(CAST(disposition AS BLOB)))<=8 AND max(length(CAST(payload_id AS BLOB)))=36 AND max(length(CAST(payload_digest AS BLOB)))=64 FROM solo_preview_effects WHERE preview_id=? AND ordinal=?`, id, n)
	if err != nil {
		return m, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT preview_id,ordinal,session_id,session_effect_ordinal,target_ref_id,target_revision,expected_head,inverse_kind,disposition,payload_id,payload_digest FROM solo_preview_effects WHERE preview_id=? AND ordinal=?`, id, n).Scan(&m.ID, &m.Ordinal, &m.Session, &m.Effect, &m.Target, &m.Revision, &m.Head, &m.Kind, &m.Disposition, &m.Payload, &m.Digest)
	if err != nil {
		return m, err
	}
	p, a, err := c.preview(id)
	if err != nil {
		return m, err
	}
	kinds := map[string][]string{"withdrawal": {"field", "create", "edge", "state", "support"}, "repair": {"fts", "vector", "state_replay"}, "restore": {"restore"}}
	if m.Revision < 1 || m.Head < 1 || !slices.Contains(kinds[p.Kind], m.Kind) || !slices.Contains([]string{"apply", "preserve", "conflict", "unknown"}, m.Disposition) || !validSHA256(m.Digest) || (m.Session == nil) != (m.Effect == nil) {
		return m, errErasureBasisSolo
	}
	if err = c.target(m.Target); err != nil {
		return m, err
	}
	if err = c.payload(m.Payload, a.owner(), a.Epoch, 0); err != nil {
		return m, err
	}
	err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads WHERE payload_id=? AND content_digest=?) AND (?=1 OR EXISTS(SELECT 1 FROM solo_preview_effects WHERE preview_id=? AND ordinal=?-1))`, m.Payload, m.Digest, n, id, n)
	if err != nil {
		return m, err
	}
	if m.Session != nil {
		if domain.ValidateSoloID(*m.Session) != nil || *m.Effect < 1 {
			return m, errErasureBasisSolo
		}
		e, _, err := c.effect(*m.Session, *m.Effect)
		if err != nil {
			return m, err
		}
		s, err := c.session(*m.Session)
		if err != nil {
			return m, err
		}
		if e.Target != m.Target || e.Revision != m.Revision || e.Kind != m.Kind || s.CoreID != a.CoreID || s.Principal != a.Principal || s.BindingKind != a.BindingKind || s.BindingID != a.BindingID || s.Project != a.Project {
			return m, errErasureBasisSolo
		}
	}
	return m, nil
}
func (c *erasureBasisSoloCapture) capturePreview(family, id string, parts []any) (any, error) {
	p, a, err := c.preview(id)
	if err != nil {
		return nil, err
	}
	if family == "solo_previews" {
		for _, r := range []struct{ p, f, k string }{{"command", "solo_commands", p.Command}, {"selector", "solo_payloads", p.Selector}, {"witness", "solo_payloads", p.Witness}} {
			if err = c.relation(r.p, r.f, 1, r.k); err != nil {
				return nil, err
			}
		}
		return p, nil
	}
	if err = c.relation("preview", "solo_previews", 1, id); err != nil {
		return nil, err
	}
	if family == "solo_preview_effects" {
		m, err := c.previewEffect(id, parts[1].(int64))
		if err != nil {
			return nil, err
		}
		if err = c.relation("target", "solo_targets", 0, m.Target); err == nil {
			err = c.relation("inverse", "solo_payloads", 1, m.Payload)
		}
		if err == nil && m.Session != nil {
			err = c.relation("effect", "solo_session_effects", 1, *m.Session, *m.Effect)
		}
		return m, err
	}
	var z erasureBasisSoloPreviewSealMetadata
	if err = c.bounds(`SELECT count(*)=1 AND max(manifest_count)>=0 AND max(length(CAST(manifest_digest AS BLOB)))=64 AND max(length(CAST(dependency_frontier_digest AS BLOB)))=64 AND max(length(CAST(coverage_payload_id AS BLOB)))=36 FROM solo_preview_seals WHERE preview_id=?`, id); err != nil {
		return nil, err
	}
	if err = c.tx.QueryRowContext(c.ctx, `SELECT preview_id,manifest_count,manifest_digest,dependency_frontier_digest,coverage_payload_id FROM solo_preview_seals WHERE preview_id=?`, id).Scan(&z.ID, &z.Count, &z.Digest, &z.Frontier, &z.Coverage); err != nil {
		return nil, err
	}
	if !validSHA256(z.Digest) || !validSHA256(z.Frontier) {
		return nil, errErasureBasisSolo
	}
	if err = c.bounds(`SELECT (SELECT count(*) FROM solo_preview_effects WHERE preview_id=?1)=?2 AND (SELECT coalesce(max(ordinal),0) FROM solo_preview_effects WHERE preview_id=?1)=?2 AND NOT EXISTS(SELECT 1 FROM solo_preview_effects WHERE preview_id=?1 AND disposition IN('conflict','unknown'))`, id, z.Count); err != nil {
		return nil, err
	}
	if err = c.payload(z.Coverage, a.owner(), a.Epoch, 0); err != nil {
		return nil, err
	}
	// Manifest/frontier commitments are retained native metadata, not recomputed
	// from a fabricated generic manifest: each operation has its own writer codec.
	return z, c.relation("coverage", "solo_payloads", 1, z.Coverage)
}

type erasureBasisSoloCompensationMetadata struct {
	Command  string `json:"command_id"`
	Ordinal  int64  `json:"effect_ordinal"`
	Preview  string `json:"preview_id"`
	Event    string `json:"event_id"`
	Target   string `json:"target_ref_id"`
	Revision int64  `json:"resulting_revision"`
	Result   string `json:"result_payload_id"`
}
type erasureBasisSoloBarrierMetadata struct {
	Command  string `json:"command_id"`
	Target   string `json:"target_ref_id"`
	Revision int64  `json:"revision"`
	Reason   string `json:"reason_payload_id"`
}
type erasureBasisSoloJobMetadata struct {
	ID       string `json:"job_id"`
	Command  string `json:"command_id"`
	Artifact string `json:"artifact_id"`
	Digest   string `json:"artifact_digest"`
	Bytes    int64  `json:"artifact_bytes"`
	Witness  string `json:"witness_payload_id"`
	Created  int64  `json:"created_at"`
}
type erasureBasisSoloIntegrityMetadata struct {
	Job       string  `json:"job_id"`
	Step      int64   `json:"step"`
	Command   string  `json:"command_id"`
	Previous  *string `json:"previous_digest"`
	Digest    string  `json:"step_digest"`
	Subsystem string  `json:"subsystem"`
	Range     string  `json:"range_payload_id"`
	Count     int64   `json:"scanned_count"`
	Findings  string  `json:"findings_payload_id"`
	State     string  `json:"state"`
	At        int64   `json:"occurred_at"`
}
type erasureBasisSoloDispositionMetadata struct {
	Command     string `json:"disposition_command_id"`
	Restore     string `json:"restore_command_id"`
	Decision    string `json:"decision"`
	Reason      string `json:"reason_payload_id"`
	Cutoff      int64  `json:"receipt_cutoff"`
	Uncertainty string `json:"uncertainty_payload_id"`
}

func (c *erasureBasisSoloCapture) job(id string) (erasureBasisSoloJobMetadata, erasureBasisSoloCommandMetadata, error) {
	var m erasureBasisSoloJobMetadata
	var a erasureBasisSoloCommandMetadata
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(command_id AS BLOB)))=36 AND max(length(CAST(artifact_id AS BLOB)))=36 AND max(length(CAST(artifact_digest AS BLOB)))=64 AND max(length(CAST(witness_payload_id AS BLOB)))=36 FROM solo_integrity_jobs WHERE job_id=?`, id)
	if err != nil {
		return m, a, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT job_id,command_id,artifact_id,artifact_digest,artifact_bytes,witness_payload_id,created_at FROM solo_integrity_jobs WHERE job_id=?`, id).Scan(&m.ID, &m.Command, &m.Artifact, &m.Digest, &m.Bytes, &m.Witness, &m.Created)
	if err != nil {
		return m, a, err
	}
	if domain.ValidateSoloID(m.Artifact) != nil || !validSHA256(m.Digest) || m.Bytes < 1 || m.Bytes > 1073741824 || m.Created < 1 {
		return m, a, errErasureBasisSolo
	}
	a, err = c.command(m.Command)
	if err != nil {
		return m, a, err
	}
	if a.Operation != "integrity.start" || a.BindingKind != "local" || m.Created < a.Admitted {
		return m, a, errErasureBasisSolo
	}
	return m, a, c.payload(m.Witness, a.owner(), a.Epoch, 0)
}
func (c *erasureBasisSoloCapture) integrityStep(id string, n int64) (erasureBasisSoloIntegrityMetadata, error) {
	var m erasureBasisSoloIntegrityMetadata
	if n < 1 {
		return m, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(command_id AS BLOB)))=36 AND coalesce(max(length(CAST(previous_digest AS BLOB))),0)<=64 AND max(length(CAST(step_digest AS BLOB)))=64 AND max(length(CAST(subsystem AS BLOB)))<=12 AND max(length(CAST(range_payload_id AS BLOB)))=36 AND max(length(CAST(findings_payload_id AS BLOB)))=36 AND max(length(CAST(state AS BLOB)))<=10 FROM solo_integrity_steps WHERE job_id=? AND step=?`, id, n)
	if err != nil {
		return m, err
	}
	err = c.tx.QueryRowContext(c.ctx, `SELECT job_id,step,command_id,previous_digest,step_digest,subsystem,range_payload_id,scanned_count,findings_payload_id,state,occurred_at FROM solo_integrity_steps WHERE job_id=? AND step=?`, id, n).Scan(&m.Job, &m.Step, &m.Command, &m.Previous, &m.Digest, &m.Subsystem, &m.Range, &m.Count, &m.Findings, &m.State, &m.At)
	if err != nil {
		return m, err
	}
	if (n == 1) != (m.Previous == nil) || m.Count < 0 || m.At < 1 || !validSHA256(m.Digest) || (m.Previous != nil && !validSHA256(*m.Previous)) || !slices.Contains([]string{"sqlite", "foreign_keys", "fts", "vector", "revisions", "checkpoints", "retention"}, m.Subsystem) || !slices.Contains([]string{"incomplete", "complete", "failed"}, m.State) {
		return m, errErasureBasisSolo
	}
	prior := sql.NullString{}
	if m.Previous != nil {
		prior = sql.NullString{String: *m.Previous, Valid: true}
	}
	raw, err := json.Marshal(soloIntegrityPageRow(id, n, m.Command, prior, m.Subsystem, m.Range, int(m.Count), m.Findings, m.State, m.At))
	if err != nil {
		return m, err
	}
	if soloDigest(raw) != m.Digest {
		return m, errErasureBasisSolo
	}
	j, start, err := c.job(id)
	if err != nil {
		return m, err
	}
	a, err := c.command(m.Command)
	if err != nil {
		return m, err
	}
	if a.Operation != "integrity.step" || a.BindingKind != "local" || a.CoreID != start.CoreID || a.Principal != start.Principal || a.BindingID != start.BindingID || a.Project != start.Project || m.At < a.Admitted || m.At < j.Created {
		return m, errErasureBasisSolo
	}
	if n > 1 {
		if err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_integrity_steps WHERE job_id=? AND step=? AND step_digest=? AND occurred_at<=?)`, id, n-1, *m.Previous, m.At); err != nil {
			return m, err
		}
	}
	for _, p := range []string{m.Range, m.Findings} {
		if err = c.payload(p, a.owner(), a.Epoch, 0); err != nil {
			return m, err
		}
	}
	return m, nil
}
func (c *erasureBasisSoloCapture) historical(kind, image string) (any, error) {
	if !slices.Contains([]string{"event", "payload"}, kind) || domain.ValidateSoloID(image) != nil {
		return nil, errErasureBasisSolo
	}
	err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(atom_id AS BLOB)))=36 AND max(length(CAST(core_id AS BLOB)))=36 AND max(length(CAST(authority_metadata AS BLOB))) BETWEEN 1 AND 65536 AND max(length(CAST(authority_digest AS BLOB)))=64 AND max(authority_version)=1 FROM solo_historical_authority WHERE image_kind=? AND image_id=?`, kind, image)
	if err != nil {
		return nil, err
	}
	var atom, core, raw, digest string
	var revision int64
	var version int
	err = c.tx.QueryRowContext(c.ctx, `SELECT atom_id,atom_revision,core_id,authority_version,authority_metadata,authority_digest FROM solo_historical_authority WHERE image_kind=? AND image_id=?`, kind, image).Scan(&atom, &revision, &core, &version, &raw, &digest)
	if err != nil {
		return nil, err
	}
	if domain.ValidateSoloID(atom) != nil || domain.ValidateSoloID(core) != nil || revision < 1 || !validSHA256(digest) || soloDigest([]byte(raw)) != digest {
		return nil, errErasureBasisSolo
	}
	var a soloHistoricalAuthority
	if err = json.Unmarshal([]byte(raw), &a); err != nil {
		return nil, err
	}
	_, canonical, err := makeSoloHistoricalAuthority(core, kind, image, atom, revision, a.Objects)
	if err != nil {
		return nil, err
	}
	if a.Version != version || a.Core != core || a.Kind != kind || a.Image != image || a.Atom != atom || a.Revision != revision || canonical != raw {
		return nil, errErasureBasisSolo
	}
	if err = checkSoloAuthorityObjectProjection(c.ctx, c.tx, a, digest); err != nil {
		return nil, err
	}
	if err = c.bounds(`SELECT EXISTS(SELECT 1 FROM atoms WHERE id=?) AND EXISTS(SELECT 1 FROM core_metadata WHERE core_id=?)`, atom, core); err != nil {
		return nil, err
	}
	f := "events"
	if kind == "event" {
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM events WHERE id=? AND atom_id=? AND atom_revision=?)`, image, atom, revision)
	} else {
		f = "solo_payloads"
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_payloads p JOIN solo_session_effects e ON p.payload_id IN(e.before_payload_id,e.after_payload_id) JOIN solo_targets t ON t.target_ref_id=e.target_ref_id WHERE p.payload_id=? AND p.core_id=? AND t.target_id=? AND t.target_kind IN('atom','relation'))`, image, core, atom)
	}
	if err != nil {
		return nil, err
	}
	imageRevision := int64(1)
	if kind == "event" {
		imageRevision = revision
	}
	if err = c.relation("image", f, imageRevision, image); err == nil {
		err = c.relation("core", "core_metadata", 0, int64(1))
	}
	for _, o := range a.Objects {
		if err != nil {
			break
		}
		if domain.ValidateSoloID(o.ID) != nil {
			err = errErasureBasisSolo
			break
		}
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM atoms WHERE id=?)`, o.ID)
		if err == nil {
			err = c.relation("authority_object", "atoms", o.Revision, o.ID)
		}
	}
	return struct {
		Authority soloHistoricalAuthority `json:"authority"`
		Digest    string                  `json:"authority_digest"`
	}{a, digest}, err
}
func (c *erasureBasisSoloCapture) captureControl(family, id string, parts []any) (any, error) {
	switch family {
	case "solo_historical_authority":
		return c.historical(id, parts[1].(string))
	case "solo_integrity_jobs":
		m, _, err := c.job(id)
		if err != nil {
			return nil, err
		}
		if err = c.relation("command", "solo_commands", 1, m.Command); err == nil {
			err = c.relation("witness", "solo_payloads", 1, m.Witness)
		}
		return m, err
	case "solo_integrity_steps":
		m, err := c.integrityStep(id, parts[1].(int64))
		if err != nil {
			return nil, err
		}
		c.fact.NativeRevision = m.Step
		for _, r := range []struct{ p, f, k string }{{"job", "solo_integrity_jobs", id}, {"command", "solo_commands", m.Command}, {"range", "solo_payloads", m.Range}, {"findings", "solo_payloads", m.Findings}} {
			if err = c.relation(r.p, r.f, 1, r.k); err != nil {
				return nil, err
			}
		}
		if m.Step > 1 {
			err = c.relation("previous", "solo_integrity_steps", m.Step-1, id, m.Step-1)
		}
		return m, err
	case "solo_compensation_receipts":
		n := parts[1].(int64)
		var m erasureBasisSoloCompensationMetadata
		if n < 1 {
			return nil, errErasureBasisSolo
		}
		err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(preview_id AS BLOB)))=36 AND max(length(CAST(event_id AS BLOB)))=36 AND max(length(CAST(target_ref_id AS BLOB)))=36 AND max(length(CAST(result_payload_id AS BLOB)))=36 FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal=?`, id, n)
		if err != nil {
			return nil, err
		}
		err = c.tx.QueryRowContext(c.ctx, `SELECT command_id,effect_ordinal,preview_id,event_id,target_ref_id,resulting_revision,result_payload_id FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal=?`, id, n).Scan(&m.Command, &m.Ordinal, &m.Preview, &m.Event, &m.Target, &m.Revision, &m.Result)
		if err != nil {
			return nil, err
		}
		a, err := c.command(id)
		if err != nil {
			return nil, err
		}
		e, err := c.previewEffect(m.Preview, n)
		if err != nil {
			return nil, err
		}
		if a.Preview == nil || *a.Preview != m.Preview || e.Target != m.Target || e.Disposition != "apply" || domain.ValidateSoloID(m.Event) != nil || m.Revision < 1 {
			return nil, errErasureBasisSolo
		}
		valid := (a.Operation == "withdraw.apply" && ((e.Kind == "support" && m.Revision == e.Head) || (e.Kind != "support" && m.Revision > e.Head))) || (a.Operation == "rebuild.apply" && m.Revision == e.Head) || (a.Operation == "restore.apply" && m.Revision == e.Revision)
		if !valid {
			return nil, errErasureBasisSolo
		}
		// Later progress or completion is valid. Select the earliest retained
		// eligible step so later appends cannot change this capture. Native receipts
		// do not retain the actual issuing step; this is a compatibility witness,
		// not proof of original issuance authorization.
		var epoch, issuanceStep int64
		err = c.tx.QueryRowContext(c.ctx, `SELECT s.policy_epoch,s.step FROM solo_command_steps s JOIN solo_payloads p ON p.payload_id=? WHERE s.command_id=? AND s.state IN('barrier_committed','running') AND ?>=s.next_effect_ordinal AND ?-s.next_effect_ordinal<16 AND p.policy_epoch=s.policy_epoch ORDER BY s.step ASC LIMIT 1`, m.Result, id, n, n).Scan(&epoch, &issuanceStep)
		if err != nil {
			return nil, err
		}
		if _, err = c.commandStep(id, issuanceStep); err != nil {
			return nil, err
		}
		if err = c.payload(m.Result, a.owner(), epoch, 0); err != nil {
			return nil, err
		}
		for _, r := range []struct {
			p, f string
			v    int64
			k    []any
		}{{"command", "solo_commands", 1, []any{id}}, {"effect", "solo_preview_effects", 1, []any{m.Preview, n}}, {"target", "solo_targets", 0, []any{m.Target}}, {"result", "solo_payloads", 1, []any{m.Result}}} {
			if err = c.relation(r.p, r.f, r.v, r.k...); err != nil {
				return nil, err
			}
		}
		return m, c.relation("eligible_step", "solo_command_steps", issuanceStep, id, issuanceStep)
	case "solo_support_barriers":
		m := erasureBasisSoloBarrierMetadata{Command: id, Target: parts[1].(string), Revision: parts[2].(int64)}
		if m.Revision < 1 {
			return nil, errErasureBasisSolo
		}
		err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(reason_payload_id AS BLOB)))=36 FROM solo_support_barriers WHERE command_id=? AND target_ref_id=? AND revision=?`, id, m.Target, m.Revision)
		if err != nil {
			return nil, err
		}
		if err = c.tx.QueryRowContext(c.ctx, `SELECT reason_payload_id FROM solo_support_barriers WHERE command_id=? AND target_ref_id=? AND revision=?`, id, m.Target, m.Revision).Scan(&m.Reason); err != nil {
			return nil, err
		}
		a, err := c.command(id)
		if err != nil {
			return nil, err
		}
		if a.Operation != "withdraw.apply" {
			return nil, errErasureBasisSolo
		}
		if err = c.target(m.Target); err != nil {
			return nil, err
		}
		if err = c.payload(m.Reason, a.owner(), a.Epoch, 0); err != nil {
			return nil, err
		}
		err = c.bounds(`SELECT EXISTS(SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND ((e.target_ref_id=? AND e.target_revision=?) OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support' AND s.target_ref_id=? AND s.revision=?)))`, a.Preview, m.Target, m.Revision, m.Target, m.Revision)
		if err != nil {
			return nil, err
		}
		if err = c.relation("command", "solo_commands", 1, id); err == nil {
			err = c.relation("target", "solo_targets", 0, m.Target)
		}
		if err == nil {
			err = c.relation("reason", "solo_payloads", 1, m.Reason)
		}
		return m, err
	case "solo_restore_dispositions":
		var m erasureBasisSoloDispositionMetadata
		err := c.bounds(`SELECT count(*)=1 AND max(length(CAST(restore_command_id AS BLOB)))=36 AND max(length(CAST(decision AS BLOB)))<=12 AND max(length(CAST(reason_payload_id AS BLOB)))=36 AND max(length(CAST(uncertainty_payload_id AS BLOB)))=36 FROM solo_restore_dispositions WHERE disposition_command_id=?`, id)
		if err != nil {
			return nil, err
		}
		err = c.tx.QueryRowContext(c.ctx, `SELECT disposition_command_id,restore_command_id,decision,reason_payload_id,receipt_cutoff,uncertainty_payload_id FROM solo_restore_dispositions WHERE disposition_command_id=?`, id).Scan(&m.Command, &m.Restore, &m.Decision, &m.Reason, &m.Cutoff, &m.Uncertainty)
		if err != nil {
			return nil, err
		}
		a, err := c.command(id)
		if err != nil {
			return nil, err
		}
		r, err := c.command(m.Restore)
		if err != nil {
			return nil, err
		}
		if m.Cutoff < 0 || !slices.Contains([]string{"quarantine", "reset_grants"}, m.Decision) || a.Operation != "restore.disposition" || r.Operation != "restore.apply" || a.BindingKind != "local" || r.BindingKind != "local" || a.CoreID != r.CoreID || a.Principal != r.Principal || a.BindingID != r.BindingID || a.Project != r.Project || a.Admitted < r.Admitted {
			return nil, errErasureBasisSolo
		}
		for _, p := range []string{m.Reason, m.Uncertainty} {
			if err = c.payload(p, a.owner(), a.Epoch, 0); err != nil {
				return nil, err
			}
		}
		for _, v := range []struct{ p, f, k string }{{"command", "solo_commands", id}, {"restore", "solo_commands", m.Restore}, {"reason", "solo_payloads", m.Reason}, {"uncertainty", "solo_payloads", m.Uncertainty}} {
			if err = c.relation(v.p, v.f, 1, v.k); err != nil {
				return nil, err
			}
		}
		return m, nil
	}
	return nil, errErasureBasisSolo
}

func captureErasureBasisSolo(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisSoloUsing(ctx, reader, family, nativeKey)
}
