package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A queued source is a versioned dependency, never authority to execute or to
// publish Knowledge. Use scalar proofs before any handler or result delivery.
func (s *Store) knowledgeMaintenanceAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, id string, revision int64, operation string) (time.Time, error) {
	if revision < 1 || revision > domain.MaxKnowledgeRevisions {
		return time.Time{}, maintenanceUnavailable()
	}
	m, err := loadKnowledgeMetadata(ctx, tx, id, int(revision))
	if err != nil || m.head != int(revision) || !knowledgeSourcesCurrent(m) {
		return time.Time{}, maintenanceUnavailable()
	}
	access, err := s.knowledgeAuthority(ctx, tx, principal, selector, m, operation, false)
	if err != nil {
		return time.Time{}, maintenanceUnavailable()
	}
	// Ordinary delivery may have one membership witness. A maintenance result
	// derives from every contributor, so require all memberships, including
	// ancestors and founding/selected evidence, regardless of support role.
	objects := map[string][]string{}
	add := func(id, raw string) error {
		scopes, err := knowledgeScopes(raw)
		if err != nil {
			return maintenanceUnavailable()
		}
		objects[id] = append(objects[id], scopes...)
		return nil
	}
	if err := add(m.id, m.members); err != nil {
		return time.Time{}, err
	}
	for _, ancestor := range m.ancestors {
		if err := add(ancestor.id, ancestor.members); err != nil {
			return time.Time{}, err
		}
	}
	for _, source := range m.sources {
		if err := add(source.ref.AssertionID, source.founding); err != nil {
			return time.Time{}, err
		}
		if err := add(source.evidence, source.scopes); err != nil {
			return time.Time{}, err
		}
	}
	for _, decision := range access.decisions {
		// WRITE covers the target; all contributors are separately checked by GET.
		for id, scopes := range objects {
			if operation != "get" && decision == access.decisions[0] && id != m.id {
				continue
			}
			permission, ok := decision.decision.Permissions[id]
			if !ok || permission.ProvenanceState != "available" {
				return time.Time{}, maintenanceUnavailable()
			}
			for _, scope := range scopes {
				found := false
				for _, witness := range permission.Witnesses {
					if witness.Scope == scope {
						found = true
						break
					}
				}
				if !found {
					return time.Time{}, maintenanceUnavailable()
				}
			}
		}
	}
	return access.expires, nil
}
