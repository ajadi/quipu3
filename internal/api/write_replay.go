package api

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// writeReplayRepository finds the first write made under a client-chosen
// command identity. found reports that the identity is taken; the receipt is
// then that write's own, or the error says why it cannot be returned.
type writeReplayRepository interface {
	ReplayAuthorizedWrite(ctx context.Context, principal string, selector *scopepolicy.Selector, c scopepolicy.Creation) (receipt scopepolicy.Receipt, found bool, err error)
}

// writeOnce makes a write named by commandID retry-safe (TASK-146: a write
// whose outcome was unknown when the serving process stopped could be stored
// twice). The command identity becomes the creation's event identity, which
// the store keeps unique. Writes of one service are taken one at a time
// (Write), so the lookup and the creation cannot interleave with another
// write of the same identity. A repeated identical write returns the first
// receipt without writing; a different write under the same identity, or one
// the caller can no longer read, is a conflict that names nothing.
func (s *AuthorizedService) writeOnce(ctx context.Context, principal string, selector *scopepolicy.Selector, op string, access scopepolicy.Access, c scopepolicy.Creation, commandID string, enroll *scopepolicy.SoloEnrollment) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	repo, ok := s.repo.(writeReplayRepository)
	if !ok {
		return zero, domain.Fail("not_available", "retry-safe writes are unavailable for this repository")
	}
	c.EventID = commandID
	receipt, found, err := repo.ReplayAuthorizedWrite(ctx, principal, selector, c)
	if found || err != nil {
		return receipt, err
	}
	receipt, err = s.create(ctx, access, c, enroll)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		// A concurrent writer of the same identity outside this service is
		// answered like a retry: the first write decides.
		if replayed, taken, replayErr := repo.ReplayAuthorizedWrite(ctx, principal, selector, c); taken {
			return replayed, replayErr
		}
	}
	return receipt, err
}
