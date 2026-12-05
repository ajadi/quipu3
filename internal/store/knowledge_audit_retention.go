package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

const maxKnowledgeAuditRetentionReceipts = 10000

func (s *Store) knowledgeAuditPrune(ctx context.Context, tx *leaseTransaction, actor knowledgeAuditActor, access knowledgeAccess, call knowledgeAuditCall, sink func(context.Context, []byte) error) error {
	if actor.mode != "local" {
		return domain.Fail("policy_rejected", "Knowledge audit retention requires the local owner")
	}
	work, err := tx.arm(access.expires)
	if err != nil {
		return err
	}
	if err := access.current(work, tx.tx, tx); err != nil {
		return err
	}
	result, wrote, err := pruneKnowledgeAudit(work, tx.tx, actor, call)
	if err != nil {
		return tx.contextError(err)
	}
	raw, err := json.Marshal(result)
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
	if err := tx.check(); err != nil {
		return err
	}
	return sink(work, raw)
}

func pruneKnowledgeAudit(ctx context.Context, tx *sql.Tx, actor knowledgeAuditActor, call knowledgeAuditCall) (domain.KnowledgeAuditPruned, bool, error) {
	r := call.request
	before := r.Before.UTC()
	result := domain.KnowledgeAuditPruned{Version: domain.KnowledgeAuditVersion, CommandID: r.CommandID, Before: before}
	limit := r.Limit
	if limit == 0 {
		limit = domain.MaxKnowledgeAuditPrune
	}

	var savedBefore, savedAt int64
	var savedLimit int
	var complete bool
	err := tx.QueryRowContext(ctx, `SELECT before_at,batch_limit,recorded_at,delivery_count,action_count,more,completed
		FROM knowledge_audit_retention WHERE owner_principal=? AND project_scope=? AND command_id=?`,
		actor.owner, r.Project, r.CommandID).Scan(&savedBefore, &savedLimit, &savedAt, &result.DeliveryCount, &result.ActionCount, &result.More, &complete)
	if err == nil {
		if !complete {
			return result, false, domain.NotAvailable("Knowledge audit retention receipt completion")
		}
		if savedBefore != before.UnixMicro() || savedLimit != limit {
			return result, false, domain.Fail("conflict", "Knowledge audit retention command differs")
		}
		result.RecordedAt = time.UnixMicro(savedAt).UTC()
		return result, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return result, false, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	if before.After(now) {
		return result, false, domain.Invalid("Knowledge audit retention cutoff cannot be in the future")
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM knowledge_audit_retention").Scan(&count); err != nil {
		return result, false, err
	}
	if count >= maxKnowledgeAuditRetentionReceipts {
		return result, false, domain.NotAvailable("Knowledge audit retention receipt capacity")
	}

	sequences, actionCount, more, err := knowledgeAuditPruneCandidates(ctx, tx, actor.owner, r.Project, before.UnixMicro(), limit)
	if err != nil {
		return result, false, err
	}
	result.DeliveryCount, result.ActionCount, result.More = len(sequences), actionCount, more
	result.RecordedAt = now
	candidate := struct {
		Receipt   domain.KnowledgeAuditPruned `json:"receipt"`
		Limit     int                         `json:"limit"`
		Sequences []int64                     `json:"sequences"`
	}{result, limit, sequences}
	if err := auditAdmit(ctx, call.admit, "knowledge_audit.retention", r.Project, actor, candidate); err != nil {
		return result, false, err
	}
	roster, err := json.Marshal(sequences)
	if err != nil {
		return result, false, err
	}
	var last int64
	if len(sequences) != 0 {
		last = sequences[len(sequences)-1]
	}
	// A native trigger applies the exact admitted roster and completes the
	// receipt within this statement, including removal of the child reports.
	_, err = tx.ExecContext(ctx, `INSERT INTO knowledge_audit_retention
		 (owner_principal,project_scope,command_id,before_at,batch_limit,sequences,through_sequence,delivery_count,action_count,more,recorded_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?)`, actor.owner, r.Project, r.CommandID, before.UnixMicro(), limit, string(roster), last,
		result.DeliveryCount, result.ActionCount, result.More, now.UnixMicro())
	return result, err == nil, err
}

func knowledgeAuditPruneCandidates(ctx context.Context, tx *sql.Tx, owner, project string, cutoff int64, limit int) ([]int64, int, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.sequence, (SELECT count(*) FROM knowledge_audit_actions a WHERE a.delivery_id=d.delivery_id)
		FROM knowledge_audit_deliveries d
		WHERE d.owner_principal=? AND d.project_scope=? AND d.offered_at<? AND coalesce(d.published_at,0)<?
			AND NOT EXISTS (SELECT 1 FROM knowledge_audit_actions a WHERE a.delivery_id=d.delivery_id AND a.reported_at>=?)
		ORDER BY d.sequence LIMIT ?`, owner, project, cutoff, cutoff, cutoff, limit+1)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	sequences := make([]int64, 0, limit)
	actionCount := 0
	for rows.Next() {
		if len(sequences) == limit {
			return sequences, actionCount, true, rows.Close()
		}
		var sequence int64
		var count int
		if err := rows.Scan(&sequence, &count); err != nil {
			return nil, 0, false, err
		}
		sequences = append(sequences, sequence)
		actionCount += count
	}
	return sequences, actionCount, false, rows.Err()
}
