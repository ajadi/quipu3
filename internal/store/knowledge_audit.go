package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const maxKnowledgeAuditDeliveries = 10000
const maxKnowledgeAuditActions = 16

type knowledgeAuditCall struct {
	request domain.KnowledgeAuditRequest
	token   string
	admit   scopepolicy.Admission
}

type knowledgeAuditActor struct {
	owner, actor, grantID, mode string
	expires                     time.Time
}

func (s *Store) LocalKnowledgeAudit(ctx context.Context, owner string, r domain.KnowledgeAuditRequest, admit scopepolicy.Admission, sink func(context.Context, []byte) error) error {
	return s.knowledgeAudit(ctx, owner, knowledgeAuditCall{request: r, admit: admit}, sink)
}

func (s *Store) ClientKnowledgeAudit(ctx context.Context, token, project string, r domain.KnowledgeAuditRequest, admit scopepolicy.Admission, sink func(context.Context, []byte) error) error {
	if token == "" || (r.Operation != "retrieve" && r.Operation != "report") || r.Project != "" {
		return domain.Fail("policy_rejected", "client Knowledge audit is restricted to its project and deliveries")
	}
	r.Project = project
	return s.knowledgeAudit(ctx, "", knowledgeAuditCall{request: r, token: token, admit: admit}, sink)
}

func (s *Store) knowledgeAudit(parent context.Context, owner string, call knowledgeAuditCall, sink func(context.Context, []byte) error) error {
	r := call.request
	if err := r.Validate(); err != nil {
		return err
	}
	if !strings.HasPrefix(r.Project, "project:") || len(r.Project) > 256 || !scopepolicy.Text(r.Project) || sink == nil || call.admit == nil {
		return domain.Invalid("Knowledge audit requires an explicit project and publication sink")
	}
	selector := &scopepolicy.Selector{CurrentProject: r.Project, Consumer: "knowledge-audit/v1"}
	if r.Operation == "retrieve" {
		return s.deliverKnowledgeView(parent, owner, selector, domain.KnowledgeQuery{Version: domain.KnowledgeVersion, KnowledgeID: r.KnowledgeID}, false,
			func(work context.Context, raw []byte, _ domain.KnowledgeView, _ []domain.EvidenceArtifactReference) error {
				return sink(work, raw)
			}, &call)
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	if r.Operation == "prune" {
		// Wait for audited delivery and its acknowledgement to finish. A
		// pending acknowledgement can make the delivery too recent to prune.
		if err := s.authority.LockContext(ctx); err != nil {
			return err
		}
		defer s.authority.Unlock()
	} else {
		if err := s.lockClientReadAuthority(ctx); err != nil {
			return err
		}
		defer s.authority.RUnlock()
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	actor, access, err := s.knowledgeAuditAuthority(ctx, tx.tx, owner, call)
	if err != nil {
		return err
	}
	if r.Operation == "list" {
		return s.knowledgeAuditList(ctx, tx, actor, access, selector, r, sink)
	}
	if r.Operation == "prune" {
		return s.knowledgeAuditPrune(ctx, tx, actor, access, call, sink)
	}
	ctx = context.WithValue(ctx, clientProjectReadKey{}, r.Project)
	m, err := loadKnowledgeMetadata(ctx, tx.tx, r.KnowledgeID, r.Revision)
	if err != nil {
		return err
	}
	old, err := s.knowledgeAuthority(ctx, tx.tx, actor.owner, selector, m, "get", false)
	if err != nil {
		return err
	}
	access.decisions = append(access.decisions, old.decisions...)
	if old.expires.Before(access.expires) {
		access.expires = old.expires
	}
	work, err := tx.arm(access.expires)
	if err != nil {
		return err
	}
	if err := access.current(work, tx.tx, tx); err != nil {
		return err
	}
	if r.Operation == "report" {
		action, wrote, err := s.knowledgeAuditReport(work, tx.tx, actor, call)
		if err != nil {
			return err
		}
		if err := access.current(work, tx.tx, tx); err != nil {
			return err
		}
		if wrote {
			if err := tx.commit(); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(action)
		if err != nil {
			return err
		}
		if err := tx.check(); err != nil {
			return err
		}
		return sink(work, raw)
	}
	return domain.Invalid("invalid Knowledge audit operation")
}

func (s *Store) knowledgeAuditAuthority(ctx context.Context, tx *sql.Tx, owner string, call knowledgeAuditCall) (knowledgeAuditActor, knowledgeAccess, error) {
	actor := knowledgeAuditActor{owner: owner, actor: owner, mode: "local"}
	now := time.Now().UTC()
	r := call.request
	var access knowledgeAccess
	if call.token != "" {
		g, err := s.validClientGrant(ctx, tx, call.token, r.Project, "read", now)
		if err != nil {
			return actor, access, err
		}
		// This operation writes metadata. Never upgrade a read-only grant.
		if _, err := s.validClientGrant(ctx, tx, call.token, r.Project, "intake", now); err != nil {
			return actor, access, err
		}
		actor = knowledgeAuditActor{owner: g.Owner, actor: g.ClientID, grantID: g.ID, mode: "shared", expires: time.UnixMicro(g.Expires).UTC()}
	}
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return actor, access, err
	}
	selector := &scopepolicy.Selector{CurrentProject: r.Project, Consumer: "knowledge-audit/v1"}
	ops := []string{"get"}
	if r.Operation != "list" {
		ops = append(ops, "write")
	}
	access.expires = actor.expires
	for _, op := range ops {
		decision, err := resolvePacketAuthority(context.WithValue(ctx, clientProjectReadKey{}, r.Project), snapshot, actor.owner, selector, op, now)
		if err != nil {
			return actor, access, err
		}
		if _, ok := decision.Grants[r.Project]; !ok {
			return actor, access, domain.Fail("policy_rejected", "Knowledge audit project authorization is unavailable")
		}
		access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
		if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
			access.expires = decision.ExpiresAt
		}
	}
	return actor, access, nil
}

func auditAdmit(ctx context.Context, admit scopepolicy.Admission, action, project string, actor knowledgeAuditActor, v any) error {
	raw, err := json.Marshal(struct {
		Kind     string `json:"kind"`
		Project  string `json:"project"`
		Owner    string `json:"owner"`
		GrantID  string `json:"grant_id,omitempty"`
		Metadata any    `json:"metadata"`
	}{action, project, actor.owner, actor.grantID, v})
	if err != nil {
		return err
	}
	return admit(ctx, raw)
}

func insertKnowledgeAuditDelivery(ctx context.Context, tx *sql.Tx, call *knowledgeAuditCall, actor knowledgeAuditActor, view domain.KnowledgeView) ([]byte, *domain.KnowledgeAuditDelivery, error) {
	reply := domain.KnowledgeAuditPublication{Version: domain.KnowledgeAuditVersion, Knowledge: view}
	write := view.Status == "accepted" && view.Freshness == "current" && view.Body != nil
	if write {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM knowledge_audit_deliveries").Scan(&count); err != nil {
			return nil, nil, err
		}
		if count >= maxKnowledgeAuditDeliveries {
			return nil, nil, domain.NotAvailable("Knowledge audit capacity")
		}
		id, err := newIntakeID()
		if err != nil {
			return nil, nil, err
		}
		at := time.Now().UTC().Truncate(time.Microsecond)
		r := call.request
		d := &domain.KnowledgeAuditDelivery{DeliveryID: id, KnowledgeID: view.KnowledgeID, Revision: view.Revision, Actor: actor.actor, Mode: actor.mode, RunID: r.RunID, OfferedAt: at}
		if err := auditAdmit(ctx, call.admit, "knowledge_audit.delivery", r.Project, actor, d); err != nil {
			return nil, nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO knowledge_audit_deliveries
			(sequence,delivery_id,project_scope,owner_principal,grant_id,actor,run_id,knowledge_id,revision,offered_at)
			VALUES(1+max(
				coalesce((SELECT max(sequence) FROM knowledge_audit_deliveries),0),
				coalesce((SELECT max(through_sequence) FROM knowledge_audit_retention),0)
			),?,?,?,?,?,?,?,?,?)`, id, r.Project, actor.owner, actor.grantID, actor.actor, r.RunID, view.KnowledgeID, view.Revision, at.UnixMicro()); err != nil {
			return nil, nil, err
		}
		reply.Delivery = d
	} else {
		reply.Knowledge.Body = nil
		reply.Knowledge.Sources = nil
		reply.Knowledge.RoleDowngrades = nil
		reply.Knowledge.ProtectedChanges = nil
		reply.Knowledge.Review = ""
	}
	raw, err := json.Marshal(reply)
	if err == nil && len(raw) > domain.MaxKnowledgeOutput {
		return nil, nil, knowledgeSaturated()
	}
	return raw, reply.Delivery, err
}

func (s *Store) knowledgeAuditReport(ctx context.Context, tx *sql.Tx, actor knowledgeAuditActor, call knowledgeAuditCall) (domain.KnowledgeAuditAction, bool, error) {
	r := call.request
	result := domain.KnowledgeAuditAction{ActionID: r.ActionID, Use: r.Use, Outcome: r.Outcome, ReportedAt: time.Now().UTC().Truncate(time.Microsecond)}
	var delivered int64
	err := tx.QueryRowContext(ctx, `SELECT offered_at FROM knowledge_audit_deliveries
		WHERE delivery_id=? AND project_scope=? AND owner_principal=? AND grant_id=? AND actor=? AND run_id=? AND knowledge_id=? AND revision=?`,
		r.DeliveryID, r.Project, actor.owner, actor.grantID, actor.actor, r.RunID, r.KnowledgeID, r.Revision).Scan(&delivered)
	if errors.Is(err, sql.ErrNoRows) {
		return result, false, knowledgeNotFound()
	}
	if err != nil {
		return result, false, err
	}
	if err := erasureIdentityAvailable(ctx, tx, "knowledge", r.KnowledgeID); err != nil {
		return result, false, err
	}
	var use, outcome string
	var at int64
	err = tx.QueryRowContext(ctx, `SELECT reported_use,outcome,reported_at FROM knowledge_audit_actions WHERE delivery_id=? AND action_id=?`, r.DeliveryID, r.ActionID).Scan(&use, &outcome, &at)
	if err == nil {
		if use != r.Use || outcome != r.Outcome {
			return result, false, domain.Fail("conflict", "Knowledge action report differs")
		}
		result.ReportedAt = time.UnixMicro(at).UTC()
		return result, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return result, false, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM knowledge_audit_actions WHERE delivery_id=?`, r.DeliveryID).Scan(&count); err != nil {
		return result, false, err
	}
	if count >= maxKnowledgeAuditActions {
		return result, false, domain.NotAvailable("Knowledge action audit capacity")
	}
	if result.ReportedAt.UnixMicro() < delivered {
		return result, false, domain.NotAvailable("Knowledge audit clock")
	}
	if err := auditAdmit(ctx, call.admit, "knowledge_audit.action", r.Project, actor, struct {
		Request domain.KnowledgeAuditRequest `json:"request"`
		Action  domain.KnowledgeAuditAction  `json:"action"`
	}{r, result}); err != nil {
		return result, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO knowledge_audit_actions(delivery_id,action_id,reported_use,outcome,reported_at) VALUES(?,?,?,?,?)`, r.DeliveryID, r.ActionID, r.Use, r.Outcome, result.ReportedAt.UnixMicro())
	return result, err == nil, err
}
