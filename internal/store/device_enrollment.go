package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Only the authenticated project owner can enumerate enrollment metadata. Use
// keyset pages to keep the private control frame bounded even with many devices.
func (s *Store) ListDevices(ctx context.Context, owner, project, after string) ([]clientgrant.DeviceInfo, error) {
	if after != "" && domain.ValidateID(after) != nil {
		return nil, domain.Invalid("invalid device cursor")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	decision, _, err := s.clientScope(ctx, tx, owner, project, "read", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT grant_id,client_id,device_kind FROM client_grants
    WHERE owner_principal=? AND project_scope=? AND device_kind<>'' AND revoked_at IS NULL AND grant_id>?
    ORDER BY grant_id LIMIT 32`, owner, project, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []clientgrant.DeviceInfo{}
	for rows.Next() {
		var d clientgrant.DeviceInfo
		if err = rows.Scan(&d.ID, &d.ClientID, &d.Kind); err != nil {
			return nil, err
		}
		result = append(result, d)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if !time.Now().Before(decision.ExpiresAt) {
		return nil, domain.Fail("policy_rejected", "device listing authorization expired")
	}
	return result, nil
}

// Revocation can reduce authority even after a policy change; project, owner
// and credential type are checked atomically with the ordinary revoke operation.
func (s *Store) RevokeDevice(ctx context.Context, owner, project, id string, now time.Time, admission scopepolicy.Admission) error {
	if domain.ValidateID(id) != nil {
		return domain.Invalid("invalid device grant ID")
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var match bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_grants WHERE grant_id=? AND owner_principal=? AND project_scope=? AND device_kind<>'' AND revoked_at IS NULL)`, id, owner, project).Scan(&match); err != nil {
		return err
	}
	if !match {
		return domain.Fail("policy_rejected", "no active device in this project")
	}
	if err = revokeClientGrantUsing(ctx, tx, owner, id, now, admission); err != nil {
		return err
	}
	return tx.Commit()
}
