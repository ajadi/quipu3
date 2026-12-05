package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
)

// Identity is the durable identifier for this Core store. It does not change when
// the SQLite file is moved or restored.
func (s *Store) Identity() string { return s.identity }

// RegisterProject makes a project configuration an explicitly known local scope.
// It is idempotent so a crash after config publication can be recovered by init.
func (s *Store) RegisterProject(ctx context.Context, projectID string) error {
	s.authority.Lock()
	defer s.authority.Unlock()
	if err := (domain.Scope{Mode: "project", ProjectID: projectID}).Validate(); err != nil {
		return domain.Invalid("invalid project identity")
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO project_registry(project_id) VALUES(?) ON CONFLICT(project_id) DO NOTHING", projectID)
	return err
}

// HasProject tells the CLI whether a configuration is bound to a registered scope.
func (s *Store) HasProject(ctx context.Context, projectID string) (bool, error) {
	if err := (domain.Scope{Mode: "project", ProjectID: projectID}).Validate(); err != nil {
		return false, domain.Invalid("invalid project identity")
	}
	var found int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM project_registry WHERE project_id=?", projectID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

const canonicalIdentityMigrationVersion = 6

// readCoreIdentity rejects an incomplete or damaged identity migration.  It must
// never mint an identity after the migration ledger has committed: that would
// make a crash between the two operations assign a different Core on recovery.
func readCoreIdentity(ctx context.Context, db epochQuerier) (string, error) {
	var identity string
	err := db.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&identity)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.Fail("incompatible_schema", "core identity is missing")
	}
	if err != nil {
		return "", domain.Fail("incompatible_schema", "core identity is unreadable")
	}
	if domain.ValidateID(identity) != nil {
		return "", domain.Fail("incompatible_schema", "core identity is invalid")
	}
	return identity, nil
}

func newCoreIdentity() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
