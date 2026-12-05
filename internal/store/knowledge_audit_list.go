package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (s *Store) knowledgeAuditList(ctx context.Context, tx *leaseTransaction, actor knowledgeAuditActor, access knowledgeAccess, selector *scopepolicy.Selector, r domain.KnowledgeAuditRequest, sink func(context.Context, []byte) error) error {
	ctx = context.WithValue(ctx, clientProjectReadKey{}, r.Project)
	m, err := loadKnowledgeMetadata(ctx, tx.tx, r.KnowledgeID, 0)
	if err != nil {
		return err
	}
	base, err := s.knowledgeAuthority(ctx, tx.tx, actor.owner, selector, m, "get", true)
	if err != nil {
		return err
	}
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	for _, item := range []knowledgeAccess{access, base} {
		if err := a.merge(tx.tx, item); err != nil {
			return err
		}
	}
	limit := r.Limit
	if limit == 0 {
		limit = 16
	}
	out := domain.KnowledgeAuditList{Version: domain.KnowledgeAuditVersion, CurrentRevision: m.revision, CurrentStatus: m.status, Entries: []domain.KnowledgeAuditEntry{}}
	if !knowledgeSourcesCurrent(m) {
		out.CurrentStatus = "stale"
	}
	rows, err := tx.tx.QueryContext(ctx, `SELECT sequence,delivery_id,revision,actor,grant_id,run_id,offered_at,published_at FROM knowledge_audit_deliveries
		WHERE owner_principal=? AND project_scope=? AND knowledge_id=? AND sequence>? ORDER BY sequence LIMIT ?`, actor.owner, r.Project, r.KnowledgeID, r.After, limit+1)
	if err != nil {
		return err
	}
	var cursor int64
	for rows.Next() {
		if len(out.Entries) == limit {
			out.Next = cursor
			break
		}
		e := domain.KnowledgeAuditEntry{Attribution: "unknown", BasisStatus: "current", Actions: []domain.KnowledgeAuditAction{}}
		e.KnowledgeID = r.KnowledgeID
		var grant string
		var at int64
		var published sql.NullInt64
		if err := rows.Scan(&cursor, &e.DeliveryID, &e.Revision, &e.Actor, &grant, &e.RunID, &at, &published); err != nil {
			rows.Close()
			return err
		}
		e.Mode = "local"
		if grant != "" {
			e.Mode = "shared"
		}
		e.OfferedAt = time.UnixMicro(at).UTC()
		if published.Valid {
			confirmed := time.UnixMicro(published.Int64).UTC()
			e.PublishedAt = &confirmed
		}
		if e.Revision != m.revision {
			e.BasisStatus = "superseded"
		} else if out.CurrentStatus == "stale" {
			e.BasisStatus = "stale"
		}
		out.Entries = append(out.Entries, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	proven := map[int]bool{m.revision: true}
	for i := range out.Entries {
		e := &out.Entries[i]
		if !proven[e.Revision] {
			h, err := loadKnowledgeMetadata(ctx, tx.tx, r.KnowledgeID, e.Revision)
			if err != nil {
				return err
			}
			old, err := s.knowledgeAuthority(ctx, tx.tx, actor.owner, selector, h, "get", true)
			if err != nil {
				return err
			}
			if err := a.merge(tx.tx, old); err != nil {
				return err
			}
			proven[e.Revision] = true
		}
		rows, err := tx.tx.QueryContext(ctx, `SELECT action_id,reported_use,outcome,reported_at FROM knowledge_audit_actions WHERE delivery_id=? ORDER BY reported_at,action_id LIMIT ?`, e.DeliveryID, maxKnowledgeAuditActions+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			var action domain.KnowledgeAuditAction
			var at int64
			if err := rows.Scan(&action.ActionID, &action.Use, &action.Outcome, &at); err != nil || len(e.Actions) == maxKnowledgeAuditActions {
				rows.Close()
				if err != nil {
					return err
				}
				return knowledgeSaturated()
			}
			action.ReportedAt = time.UnixMicro(at).UTC()
			e.Actions = append(e.Actions, action)
			if action.Use == "used" {
				e.Attribution = "reported_used"
			} else if e.Attribution == "unknown" {
				e.Attribution = "reported_not_used"
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		e.ReviewRequired = e.Attribution == "reported_used" && e.BasisStatus != "current"
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if len(raw) > domain.MaxKnowledgeOutput {
		return knowledgeSaturated()
	}
	if err := a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	return sink(work, raw)
}
