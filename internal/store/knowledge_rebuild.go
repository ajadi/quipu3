package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type rebuildPlan struct {
	Principal, Command, Fingerprint, Selector, Target, Plan, Job, Digest string
	Revision                                                             int
	Proposal, Recorded                                                   sql.NullInt64
}

func rebuildDigest(r rebuildPlan) string {
	r.Digest = ""
	r.Proposal, r.Recorded = sql.NullInt64{}, sql.NullInt64{}
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func rebuildLoad(ctx context.Context, tx *sql.Tx, p, c string) (rebuildPlan, error) {
	var r rebuildPlan
	if err := erasureIdentityAvailable(ctx, tx, "knowledge_rebuild_plan", erasureRebuildID(p, c)); err != nil {
		return r, err
	}
	e := tx.QueryRowContext(ctx, `SELECT principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest,proposal_revision,proposal_recorded FROM knowledge_rebuild_plans WHERE principal=? AND command_id=?`, p, c).Scan(&r.Principal, &r.Command, &r.Fingerprint, &r.Selector, &r.Target, &r.Revision, &r.Plan, &r.Job, &r.Digest, &r.Proposal, &r.Recorded)
	return r, e
}
func rebuildRequest(selector *scopepolicy.Selector, r domain.KnowledgeRebuild) maintenance.Request {
	q := maintenance.Request{Selector: selector, Scopes: r.Proposal.Memberships, Handler: r.Handler, HandlerVersion: r.HandlerVersion, IdempotencyKey: "knowledge-rebuild:" + r.CommandID, DependencyToken: r.DependencyToken, Input: r.Input, Priority: r.Priority}
	for _, v := range r.Proposal.Body.Sources {
		q.Sources = append(q.Sources, maintenance.Source{Kind: "assertion", ID: v.AssertionID, Revision: int64(v.Version)})
	}
	for _, v := range r.Proposal.Body.Parents {
		q.Sources = append(q.Sources, maintenance.Source{Kind: "knowledge", ID: v.KnowledgeID, Revision: int64(v.Revision)})
	}
	return q
}
func rebuildMerge(a, b knowledgeAccess) knowledgeAccess {
	a.decisions = append(a.decisions, b.decisions...)
	if a.expires.IsZero() {
		a.expires = b.expires
	} else if !b.expires.IsZero() {
		a.expires = minTime(a.expires, b.expires)
	}
	return a
}

// All target metadata, including the old selected and current live closures, is
// authorized before plan comparison, queue result hydration or receipt disclosure.
func (s *Store) rebuildAuthority(ctx context.Context, tx *sql.Tx, p string, selector *scopepolicy.Selector, r domain.KnowledgeRebuild, cas bool) (knowledgeAccess, error) {
	old, a, e := s.lineageAuthorize(ctx, tx, p, selector, r.Proposal.KnowledgeID, r.Proposal.ExpectedRevision)
	if e != nil {
		return a, e
	}
	if cas && old.head != r.Proposal.ExpectedRevision {
		return a, domain.Fail("conflict", "Knowledge rebuild target changed")
	}
	if cas && knowledgeSourcesCurrent(old) {
		return a, domain.Fail("conflict", "Knowledge rebuild target is already current")
	}
	members, _ := json.Marshal(r.Proposal.Memberships)
	ids := []string{}
	for _, v := range r.Proposal.Body.Sources {
		ids = append(ids, v.AssertionID)
	}
	if old.members != string(members) || !slices.Equal(ids, old.fixed) {
		return a, domain.Fail("conflict", "Knowledge rebuild identity changed")
	}
	fresh := old
	fresh.sources = nil
	for _, v := range r.Proposal.Body.Sources {
		info, e := knowledgeLoadSource(ctx, tx, v)
		if e != nil {
			return a, e
		}
		fresh.sources = append(fresh.sources, info)
	}
	if e = knowledgeResolveLineage(ctx, tx, &fresh, r.Proposal.Body.Parents); e != nil {
		return a, e
	}
	support, e := s.knowledgeAuthority(ctx, tx, p, selector, fresh, "write", false)
	if e != nil {
		return a, e
	}
	if e = lineageAllMemberships(ctx, tx, fresh, support); e != nil {
		return a, e
	}
	if !knowledgeSourcesCurrent(fresh) {
		return a, domain.Fail("conflict", "Knowledge rebuild support changed")
	}
	return rebuildMerge(a, support), nil
}
func (s *Store) EnqueueKnowledgeRebuild(parent context.Context, p string, selector *scopepolicy.Selector, r domain.KnowledgeRebuild, registry *maintenance.Registry, admit scopepolicy.Admission) (domain.KnowledgeRebuildReceipt, error) {
	var zero domain.KnowledgeRebuildReceipt
	if admit == nil || registry == nil {
		return zero, domain.Fail("policy_rejected", "complete rebuild admission is required")
	}
	r, e := domain.NormalizeKnowledgeRebuild(r)
	if e != nil {
		return zero, e
	}
	intent, hash, e := knowledgeRequest(p, selector, "enqueue_rebuild", r)
	if e != nil {
		return zero, e
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	g, e := s.beginLeaseTransaction(ctx)
	if e != nil {
		return zero, e
	}
	defer g.close()
	old, e := rebuildLoad(ctx, g.tx, p, r.CommandID)
	exists := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return zero, e
	}
	auth, e := s.rebuildAuthority(ctx, g.tx, p, selector, r, !exists)
	if e != nil {
		return zero, e
	}
	if exists {
		ctx, e = g.arm(auth.expires)
		if e != nil {
			return zero, e
		}

		if old.Digest != rebuildDigest(old) {
			return zero, knowledgeNotFound()
		}
		if old.Fingerprint != hash {
			return zero, domain.Fail("conflict", "Knowledge rebuild command changed")
		}
		if e = auth.current(ctx, g.tx, g); e != nil {
			return zero, e
		}
		return domain.KnowledgeRebuildReceipt{JobID: old.Job, KnowledgeID: old.Target, Revision: old.Revision}, nil
	}
	var owner, total int
	if e = g.tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM knowledge_rebuild_plans WHERE principal=? LIMIT 1000)", p).Scan(&owner); e != nil {
		return zero, e
	}
	if e = g.tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM knowledge_rebuild_plans LIMIT 10000)").Scan(&total); e != nil {
		return zero, e
	}
	if owner >= 1000 || total >= 10000 {
		return zero, knowledgeSaturated()
	}
	// Complete intent is admitted before the queue helper can write any durable row.
	if e = admitAuthorization(ctx, admit, json.RawMessage(intent)); e != nil {
		return zero, e
	}
	job, decision, e := s.enqueueMaintenanceDecisionInTx(ctx, g.tx, p, rebuildRequest(selector, r), registry, admit, time.Now().UTC(), time.Now().UTC())
	if e != nil {
		return zero, e
	}
	auth = rebuildMerge(auth, knowledgeAccess{decisions: []*authorizedAccess{{store: s, decision: decision}}, expires: decision.ExpiresAt})
	ctx, e = g.arm(auth.expires)
	if e != nil {
		return zero, e
	}
	r.Input = nil
	plan, _ := json.Marshal(r)
	sel, _ := json.Marshal(selector)
	row := rebuildPlan{Principal: p, Command: r.CommandID, Fingerprint: hash, Selector: string(sel), Target: r.Proposal.KnowledgeID, Revision: r.Proposal.ExpectedRevision, Plan: string(plan), Job: job.JobID}
	row.Digest = rebuildDigest(row)
	if e = admitAuthorization(ctx, admit, row); e != nil {
		return zero, e
	}
	if e = auth.current(ctx, g.tx, g); e != nil {
		return zero, e
	}
	if e = knowledgeFault("rebuild_enqueue_before_commit"); e != nil {
		return zero, e
	}
	_, e = g.tx.ExecContext(ctx, `INSERT INTO knowledge_rebuild_plans(principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest) VALUES(?,?,?,?,?,?,?,?,?)`, p, r.CommandID, hash, string(sel), row.Target, row.Revision, string(plan), job.JobID, row.Digest)
	if e != nil {
		return zero, e
	}
	if e = g.commit(); e != nil {
		return zero, e
	}
	if e = knowledgeFault("rebuild_enqueue_after_commit"); e != nil {
		return zero, e
	}
	return domain.KnowledgeRebuildReceipt{JobID: job.JobID, KnowledgeID: row.Target, Revision: row.Revision}, nil
}

func (s *Store) ProposeKnowledgeRebuild(parent context.Context, p string, selector *scopepolicy.Selector, q domain.KnowledgeRebuildProposal, registry *maintenance.Registry, admit scopepolicy.Admission) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
	if q.Version != 1 || domain.ValidateID(q.CommandID) != nil || registry == nil || admit == nil {
		return zero, domain.Invalid("invalid Knowledge rebuild proposal")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	g, e := s.beginLeaseTransaction(ctx)
	if e != nil {
		return zero, e
	}
	defer g.close()
	row, e := rebuildLoad(ctx, g.tx, p, q.CommandID)
	if e != nil {
		return zero, knowledgeNotFound()
	}
	var r domain.KnowledgeRebuild
	if row.Digest != rebuildDigest(row) || len(row.Plan) > 32<<10 || json.Unmarshal([]byte(row.Plan), &r) != nil || r.CommandID != row.Command || r.Proposal.KnowledgeID != row.Target || r.Proposal.ExpectedRevision != row.Revision {
		return zero, knowledgeNotFound()
	}
	auth, e := s.rebuildAuthority(ctx, g.tx, p, selector, r, !row.Proposal.Valid)
	if e != nil {
		return zero, e
	}
	sel, _ := json.Marshal(selector)
	if string(sel) != row.Selector {
		return zero, domain.Fail("conflict", "Knowledge rebuild selector changed")
	}
	if row.Proposal.Valid {
		m, a, e := s.lineageAuthorize(ctx, g.tx, p, selector, row.Target, int(row.Proposal.Int64))
		if e != nil {
			return zero, e
		}
		auth = rebuildMerge(auth, a)
		ctx, e = g.arm(auth.expires)
		if e != nil {
			return zero, e
		}
		if e = auth.current(ctx, g.tx, g); e != nil {
			return zero, e
		}
		if m.operation != "derive" || m.command != r.Proposal.CommandID || m.principal != p || m.recorded != row.Recorded.Int64 {
			return zero, knowledgeNotFound()
		}
		return domain.KnowledgeReceipt{Version: 1, KnowledgeID: row.Target, Revision: int(row.Proposal.Int64), Status: "proposed", RecordedAt: time.UnixMicro(row.Recorded.Int64).UTC()}, nil
	}
	var state, actor, handler, token string
	var version, bytes int
	if e = erasureIdentityAvailable(ctx, g.tx, "maintenance_job", row.Job); e != nil {
		return zero, e
	}
	e = g.tx.QueryRowContext(ctx, `SELECT state,principal,handler,handler_version,dependency_token,COALESCE(length(CAST(result AS BLOB)),0) FROM maintenance_jobs WHERE job_id=?`, row.Job).Scan(&state, &actor, &handler, &version, &token, &bytes)
	if e != nil || state != "succeeded" || actor != p || handler != r.Handler || version != r.HandlerVersion || token != r.DependencyToken || bytes < 1 || bytes > maintenance.MaxResultBytes {
		return zero, domain.Fail("not_available", "Knowledge rebuild result unavailable")
	}
	request := rebuildRequest(selector, r)
	decision, e := s.maintenanceAuthority(ctx, g.tx, p, request, "write", "get", time.Now().UTC())
	if e != nil {
		return zero, e
	}
	capability, live := registry.Live(r.Handler, r.HandlerVersion, r.Proposal.Memberships, time.Now().UTC())
	if !live || capability.Handler.Validate(ctx, r.DependencyToken) != nil {
		return zero, domain.Fail("not_available", "Knowledge rebuild capability unavailable")
	}
	decision.ExpiresAt = minTime(decision.ExpiresAt, capability.ExpiresAt)
	auth = rebuildMerge(auth, knowledgeAccess{decisions: []*authorizedAccess{{store: s, decision: decision}}, expires: decision.ExpiresAt})
	ctx, e = g.arm(auth.expires)
	if e != nil {
		return zero, e
	}
	if e = auth.current(ctx, g.tx, g); e != nil {
		return zero, e
	}
	// No result JSON is hydrated before complete metadata authority and CAS.
	var raw string
	if e = g.tx.QueryRowContext(ctx, "SELECT result FROM maintenance_jobs WHERE job_id=? AND state='succeeded'", row.Job).Scan(&raw); e != nil {
		return zero, e
	}
	var body domain.KnowledgeBody
	if json.Unmarshal([]byte(raw), &body) != nil {
		return zero, domain.Invalid("invalid Knowledge rebuild result")
	}
	body, e = domain.NormalizeKnowledgeBody(body)
	if e != nil {
		return zero, e
	}
	content := body.Content
	body.Content = ""
	expected, _ := json.Marshal(r.Proposal.Body)
	actual, _ := json.Marshal(body)
	if string(expected) != string(actual) {
		return zero, domain.Fail("conflict", "Knowledge rebuild result changed admitted metadata")
	}
	body.Content = content
	r.Proposal.Body = body
	r.Proposal, e = domain.NormalizeKnowledgeDerive(r.Proposal)
	if e != nil {
		return zero, e
	}
	intent, hash, e := knowledgeRequest(p, selector, "derive", r.Proposal)
	if e != nil {
		return zero, e
	}
	// A proposal command already used outside this plan cannot bind a new receipt.
	var used bool
	if e = g.tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM knowledge_commands WHERE principal=? AND command_id=?)", p, r.Proposal.CommandID).Scan(&used); e != nil {
		return zero, e
	}
	if used {
		return zero, domain.Fail("conflict", "Knowledge rebuild proposal command already used")
	}
	hook := func(work context.Context, tx *sql.Tx, receipt domain.KnowledgeReceipt) error {
		candidate := struct {
			Plan    rebuildPlan
			Receipt domain.KnowledgeReceipt
		}{row, receipt}
		if e := admitAuthorization(work, admit, candidate); e != nil {
			return e
		}
		result, e := tx.ExecContext(work, `UPDATE knowledge_rebuild_plans SET proposal_revision=?,proposal_recorded=? WHERE principal=? AND command_id=? AND proposal_revision IS NULL`, receipt.Revision, receipt.RecordedAt.UnixMicro(), p, row.Command)
		if e != nil {
			return e
		}
		n, e := result.RowsAffected()
		if e != nil {
			return e
		}
		if n != 1 {
			return domain.Fail("conflict", "Knowledge rebuild receipt changed")
		}
		return nil
	}
	expiry := auth.expires
	return s.deriveKnowledgeInTx(ctx, g, p, selector, r.Proposal, intent, hash, admit, auth, hook, &expiry)
}
