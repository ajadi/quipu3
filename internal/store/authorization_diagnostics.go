package store

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type authorizationCounters struct {
	denied atomic.Uint64
	stale  atomic.Uint64
}

func (s *Store) recordAuthorizationDenial(err error) {
	var de *domain.Error
	if errors.As(err, &de) && (de.Code == "policy_rejected" || de.Code == "not_found") {
		s.authorizationCounters.denied.Add(1)
	}
}

// AuthorizationDiagnostics is a trusted composition seam, like ConfigureAuthorization.
// External adapters must use AuthorizedService.Diagnostics, which authenticates owner
// authority. This snapshot is not durable and contains no per-object/scope metrics.
func (s *Store) AuthorizationDiagnostics(ctx context.Context) (scopepolicy.Diagnostics, error) {
	if err := ctx.Err(); err != nil {
		return scopepolicy.Diagnostics{}, err
	}
	return scopepolicy.Diagnostics{DeniedOperations: s.authorizationCounters.denied.Load(), StaleHandleRejections: s.authorizationCounters.stale.Load()}, nil
}
