package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// FinishOlderReportedNotes is local server maintenance for evidence admitted
// before synchronous reported-note completion. It exposes no network method.
func (s *AuthorizedService) FinishOlderReportedNotes(ctx context.Context, project string, exported func(string) (bool, error)) error {
	repo, ok := s.repo.(interface {
		FinishOlderReportedNotes(context.Context, string, string, int64, func(string) (bool, error), scopepolicy.Admission) (int64, time.Time, error)
	})
	if !ok {
		return domain.NotAvailable("reported note completion")
	}
	var after int64
	var earliest time.Time
	for {
		principal, err := s.principal(ctx)
		if err != nil {
			return err
		}
		owner, err := s.auth.Owner(ctx)
		if err != nil || !owner {
			return domain.Fail("policy_rejected", "reported note maintenance requires the current local owner")
		}
		next, revisit, err := repo.FinishOlderReportedNotes(ctx, principal, project, after, exported, s.admitFinal)
		if err != nil {
			return err
		}
		if !revisit.IsZero() && (earliest.IsZero() || revisit.Before(earliest)) {
			earliest = revisit
		}
		if next != 0 {
			after = next
			continue
		}
		if earliest.IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(earliest)):
		}
		after, earliest = 0, time.Time{}
	}
}
