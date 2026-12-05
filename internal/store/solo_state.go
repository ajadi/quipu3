package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The absent image is explicit: it is not a fabricated revision-zero state.
type soloStateImage struct {
	Present   bool   `json:"present"`
	Revision  int64  `json:"revision"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	Sequence  int64  `json:"source_sequence"`
	UpdatedAt int64  `json:"updated_at"`
}

// completeSoloState runs in the projection/effect/outbox/checkpoint transaction.
// Non-enrolled historical events retain their existing processing behavior.
func (s *Store) completeSoloState(ctx context.Context, tx *sql.Tx, row stateRow, step StateStep, before soloStateImage, erased bool, now time.Time, admission scopepolicy.Admission) error {
	var id, session, core, principal, project, kind, binding, work string
	var epoch, admitted int64
	err := tx.QueryRowContext(ctx, `SELECT a.admission_id,a.session_id,s.core_id,s.principal,s.project_scope,s.binding_kind,s.binding_id,a.policy_epoch,a.admitted_at
		FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id WHERE a.origin_kind='intake' AND a.origin_id=?`, row.receipt).
		Scan(&id, &session, &core, &principal, &project, &kind, &binding, &epoch, &admitted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if now.UnixMicro() < admitted {
		return domain.Fail("integrity_failure", "Solo consumer completion predates admission")
	}
	if err = tx.QueryRowContext(ctx, `SELECT work_digest FROM solo_session_consumers WHERE admission_id=? AND consumer='state' AND parent_consumer IS NULL`, id).Scan(&work); err != nil {
		return err
	}
	roots, _, err := soloIntakeRoots(row.receipt, row.fingerprint)
	if err != nil {
		return err
	}
	matched := false
	for _, root := range roots {
		if root.Consumer == "state" && root.Digest == work {
			matched = true
		}
	}
	if !matched {
		return domain.Fail("integrity_failure", "Solo state work fingerprint is inconsistent")
	}
	var completed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer='state')`, id).Scan(&completed); err != nil {
		return err
	}
	if completed {
		return domain.Fail("integrity_failure", "Solo state work completed before checkpoint")
	}
	origin := soloIntakeAdmission{id: session, principal: principal, binding: binding, kind: kind, selector: scopepolicy.Selector{CurrentProject: project}}
	if erased {
		if err = origin.recoverEnrollment(ctx, tx, intake.Receipt{ReceiptID: row.receipt, ObservedAt: time.UnixMicro(row.observed)}, row.fingerprint, nil); err != nil {
			return err
		}
	}
	if err = s.soloStateClientAuthority(ctx, tx, row, time.Now().UTC()); err != nil {
		return err
	}
	if !erased {
		var canonical, source string
		if err = tx.QueryRowContext(ctx, `SELECT envelope,source_namespace FROM intake_events WHERE receipt_id=?`, row.receipt).Scan(&canonical, &source); err != nil {
			return err
		}
		parsed, e := intake.Parse([]byte(canonical))
		if e != nil || parsed.Fingerprint != row.fingerprint {
			return domain.Fail("integrity_failure", "Solo state origin is inconsistent")
		}
		if err = origin.recover(ctx, tx, intake.Receipt{ReceiptID: row.receipt, SourceNamespace: source, ObservedAt: time.UnixMicro(row.observed)}, parsed); err != nil {
			return err
		}
	}
	var ordinal int64
	var sources []soloPayloadSource
	if step.Outcome == "accepted" && !erased {
		allowed, e := stateAuthority(ctx, tx, s, principal, project, "get", time.Now().UTC())
		if e != nil {
			return e
		}
		if !allowed {
			return domain.Fail("policy_rejected", "Solo state images require current read authority")
		}
		var change intake.StateChange
		parsed, e := intake.Parse([]byte(row.envelope))
		if e != nil {
			return e
		}
		change, e = intake.StatePayload(parsed)
		if e != nil {
			return e
		}
		target := domain.SoloTarget{Kind: "state", ProjectScope: project, StateKind: change.Kind, EntityID: change.EntityID}
		if err = target.Validate(); err != nil {
			return err
		}
		var ref string
		err = tx.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE target_kind='state' AND project_scope=? AND state_kind=? AND entity_id=?`, project, change.Kind, change.EntityID).Scan(&ref)
		if errors.Is(err, sql.ErrNoRows) {
			ref, err = newIntakeID()
			if err != nil {
				return err
			}
			if err = admitAuthorization(ctx, admission, map[string]any{"target_ref_id": ref, "target": target}); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO solo_targets(target_ref_id,target_kind,project_scope,state_kind,entity_id) VALUES(?,'state',?,?,?)`, ref, project, change.Kind, change.EntityID); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		after := soloStateImage{true, int64(change.Revision), change.Status, change.Detail, row.sequence, row.observed}
		if before.Revision < 0 || before.Revision+1 != after.Revision ||
			(before.Present && before.Revision < 1) ||
			(!before.Present && (before.Status != "" || before.Detail != "" ||
				(before.Revision == 0 && (before.Sequence != 0 || before.UpdatedAt != 0)) ||
				(before.Revision > 0 && (before.Sequence <= 0 || before.UpdatedAt <= 0)))) {
			return domain.Fail("integrity_failure", "Solo state before image does not match transition")
		}
		var previous []soloPayloadSource
		if before.Revision > 0 {
			previous = []soloPayloadSource{{TargetRefID: ref, Revision: before.Revision, Role: "privacy"}, {TargetRefID: ref, Revision: before.Revision, Role: "support"}}
		}
		sources = append(append([]soloPayloadSource{}, previous...), soloPayloadSource{TargetRefID: ref, Revision: after.Revision, Role: "privacy"})
		values := []any{[]string{"revision", "status", "detail", "source_sequence", "updated_at"}, before, after}
		var payloads [3]soloPayload
		for i, value := range values {
			refs := sources
			if i == 1 {
				refs = previous
			}
			payloads[i], err = newSoloSourcedPayload(core, principal, project, epoch, now.UnixMicro(), value, refs)
			if err != nil {
				return err
			}
			if err = admitAuthorization(ctx, admission, payloads[i]); err != nil {
				return err
			}
		}
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0)+1 FROM solo_session_effects WHERE session_id=?`, session).Scan(&ordinal); err != nil {
			return err
		}
		metadata := map[string]any{"session_id": session, "ordinal": ordinal, "admission_id": id, "consumer": "state", "effect_kind": "state", "target": target, "target_ref_id": ref, "target_revision": after.Revision, "origin_id": row.receipt, "origin_revision": 1, "exact_fields_payload_id": payloads[0].ID, "before_payload_id": payloads[1].ID, "after_payload_id": payloads[2].ID, "before_digest": payloads[1].Digest, "after_digest": payloads[2].Digest}
		if err = admitAuthorization(ctx, admission, metadata); err != nil {
			return err
		}
		for _, p := range payloads {
			if err = insertSoloPayload(ctx, tx, p); err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_effects(session_id,ordinal,admission_id,consumer,effect_kind,target_ref_id,target_revision,origin_kind,origin_id,origin_revision,exact_fields_payload_id,before_payload_id,after_payload_id,before_digest,after_digest) VALUES(?,?,?,'state','state',?,?,'intake',?,1,?,?,?,?,?)`, session, ordinal, id, ref, after.Revision, row.receipt, payloads[0].ID, payloads[1].ID, payloads[2].ID, payloads[1].Digest, payloads[2].Digest); err != nil {
			return err
		}
		// newSoloSourcedPayload establishes the canonical source order.
		var envelope struct {
			Sources []soloPayloadSource `json:"sources"`
		}
		if err = json.Unmarshal(payloads[0].Content, &envelope); err != nil {
			return err
		}
		sources = envelope.Sources
		for _, source := range sources {
			if _, err = tx.ExecContext(ctx, `INSERT INTO solo_effect_sources(session_id,ordinal,target_ref_id,revision,role) VALUES(?,?,?,?,?)`, session, ordinal, source.TargetRefID, source.Revision, source.Role); err != nil {
				return err
			}
		}
		encoded, e := json.Marshal(sources)
		if e != nil {
			return e
		}
		if err = admitAuthorization(ctx, admission, map[string]any{"session_id": session, "ordinal": ordinal, "source_count": len(sources), "sources_digest": soloDigest(encoded)}); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_effect_seals(session_id,ordinal,source_count,sources_digest) VALUES(?,?,?,?)`, session, ordinal, len(sources), soloDigest(encoded)); err != nil {
			return err
		}
	}
	result, err := newSoloSourcedPayload(core, principal, project, epoch, now.UnixMicro(), map[string]any{"receipt_id": row.receipt, "sequence": row.sequence, "outcome": step.Outcome, "erased": erased, "effect_ordinal": ordinal}, sources)
	if err != nil {
		return err
	}
	if err = admitAuthorization(ctx, admission, result); err != nil {
		return err
	}
	if err = admitAuthorization(ctx, admission, map[string]any{"admission_id": id, "consumer": "state", "work_digest": work, "result_payload_id": result.ID, "completed_at": now.UnixMicro()}); err != nil {
		return err
	}
	if err = insertSoloPayload(ctx, tx, result); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_session_consumer_receipts(admission_id,consumer,work_digest,result_payload_id,completed_at) VALUES(?,'state',?,?,?)`, id, work, result.ID, now.UnixMicro())
	return err
}

// Delivery uses the original grant, never a replacement credential with the same
// client name. Historical attribution alone cannot authorize current work.
func (s *Store) soloStateClientAuthority(ctx context.Context, tx *sql.Tx, row stateRow, now time.Time) error {
	var id, client, owner, project string
	var revision int64
	err := tx.QueryRowContext(ctx, `SELECT a.grant_id,a.grant_revision,s.binding_id,s.principal,s.project_scope
		FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id
		WHERE a.origin_kind='intake' AND a.origin_id=? AND s.binding_kind='client'`, row.receipt).Scan(&id, &revision, &client, &owner, &project)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	g, err := loadClientGrant(ctx, tx, id)
	if err != nil {
		return err
	}
	if g.Revoked.Valid || g.Revision != revision || g.ClientID != client || g.Owner != owner || g.Project != project || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
		return domain.Fail("policy_rejected", "Solo consumer original client grant is unavailable")
	}
	action := "intake"
	switch row.eventType {
	case "state.change/1":
		action = "state"
	case "worker.result/1":
		action = "result"
	}
	var actions []string
	if json.Unmarshal([]byte(g.Actions), &actions) != nil {
		return domain.Fail("policy_rejected", "Solo consumer client actions are invalid")
	}
	for _, required := range []string{"operations", action} {
		if !slices.Contains(actions, required) {
			return domain.Fail("policy_rejected", "Solo consumer client action is unavailable")
		}
		decision, currentRevision, e := s.clientScope(ctx, tx, owner, project, required, now)
		if e != nil {
			return e
		}
		if currentRevision != g.PolicyRevision || decision.Epoch != g.PolicyEpoch || !now.Before(decision.ExpiresAt) {
			return domain.Fail("policy_rejected", "Solo consumer client policy changed or expired")
		}
	}
	return nil
}
