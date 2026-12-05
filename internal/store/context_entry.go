package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// selectedReadAuthority requires grants for every explicitly requested scope.
// The user's own scope remains derived from the trusted identity binding.
func (s *Store) selectedReadAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector) (scopepolicy.Snapshot, knowledgeAccess, error) {
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	var access knowledgeAccess
	if err != nil {
		return snapshot, access, err
	}
	issued := time.Now().UTC()
	for _, operation := range []string{"search", "get"} {
		decision, err := resolvePacketAuthority(ctx, snapshot, principal, selector, operation, issued)
		if err != nil {
			return snapshot, access, err
		}
		for _, scope := range append([]string{selector.CurrentProject}, selector.RelatedScopes...) {
			if _, granted := decision.Grants[scope]; !granted {
				return snapshot, access, domain.Fail("policy_rejected", "selected scope requires a current read grant")
			}
		}
		access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
		if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
			access.expires = decision.ExpiresAt
		}
	}
	return snapshot, access, nil
}

func (s *Store) ValidateContextEntry(parent context.Context, principal string, entry contextpolicy.Entry) (retErr error) {
	if err := entry.Validate(); err != nil {
		return err
	}
	selector := entry.AuthoritySelector()
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	workContext := ctx
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, workContext, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	_, access, err := s.selectedReadAuthority(ctx, transaction.tx, principal, &selector)
	if err != nil {
		return err
	}
	expiry = access.expires
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	for _, decision := range access.decisions {
		if err = decision.currentUsing(ctx, transaction.tx); err != nil {
			return err
		}
	}
	return transaction.check()
}
