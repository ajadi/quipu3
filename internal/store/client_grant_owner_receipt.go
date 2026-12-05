package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// LocalClientGrantReceipt contains nonsecret metadata only. The ID was durably
// recorded by the trusted precommit callback, never inferred from a timestamp.
type LocalClientGrantReceipt struct {
	ID      string
	Revoked bool
}

func (s *Store) FindLocalClientGrantReceipt(ctx context.Context, owner, project, client, id string, expires time.Time) (*LocalClientGrantReceipt, error) {
	if domain.ValidateID(id) != nil || !clientIDPattern.MatchString(client) || expires.IsZero() {
		return nil, domain.Invalid("invalid local grant recovery binding")
	}
	if err := s.VerifyLocalOwner(owner); err != nil {
		return nil, err
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	decision, revision, err := s.clientScope(ctx, tx, owner, project, "read", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	var revoked sql.NullInt64
	var gotOwner, gotProject, gotClient, actions string
	var end int64
	err = tx.QueryRowContext(ctx, `SELECT owner_principal,project_scope,client_id,valid_until,actions,revoked_at FROM client_grants WHERE grant_id=?`, id).Scan(&gotOwner, &gotProject, &gotClient, &end, &actions, &revoked)
	if err == nil && (gotOwner != owner || gotProject != project || gotClient != client || end != expires.UTC().UnixMicro() || actions != `["intake","read"]`) {
		return nil, domain.Fail("policy_rejected", "local grant recovery binding differs")
	}
	var found *LocalClientGrantReceipt
	if err == nil {
		found = &LocalClientGrantReceipt{ID: id, Revoked: revoked.Valid}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	fresh, current, err := s.clientScope(ctx, tx, owner, project, "read", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if fresh.Epoch != decision.Epoch || current != revision {
		return nil, domain.Fail("policy_rejected", "local grant recovery authority changed")
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if err = s.VerifyLocalOwner(owner); err != nil {
		return nil, err
	}
	return found, nil
}
