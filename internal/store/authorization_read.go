package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// AuthorizationConfiguration returns the current scope policy, the registered
// scopes and the configuration revision, for owner bootstrap planning
// (TASK-144). It reads no objects and grants nothing: a change still goes
// through the authenticated, WritePolicy-admitted Configure path. A store in
// restore quarantine is refused as it is for every ordinary read.
func (s *Store) AuthorizationConfiguration(ctx context.Context) (scopepolicy.Configuration, map[string]bool, int64, error) {
	var policy scopepolicy.Configuration
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return policy, nil, 0, err
	}
	defer tx.Rollback()
	if err = erasureRestoreAvailable(ctx, tx); err != nil {
		return policy, nil, 0, err
	}
	var revision int64
	var configuration string
	if err = tx.QueryRowContext(ctx, `SELECT revision,configuration FROM authorization_config WHERE singleton=1`).Scan(&revision, &configuration); err != nil {
		return policy, nil, 0, err
	}
	if err = json.Unmarshal([]byte(configuration), &policy); err != nil {
		return policy, nil, 0, domain.Fail("policy_unavailable", "policy configuration is invalid")
	}
	list, err := membershipStringsPrepared(ctx, tx, nil, "SELECT scope_id FROM scope_registry ORDER BY scope_id")
	if err != nil {
		return policy, nil, 0, err
	}
	scopes := make(map[string]bool, len(list))
	for _, scope := range list {
		scopes[scope] = true
	}
	return policy, scopes, revision, nil
}
