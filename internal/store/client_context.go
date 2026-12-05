package store

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// lockClientReadAuthority waits in arrival order and stops waiting when the
// request is cancelled, leaving no goroutine behind. Successful callers must
// RUnlock once.
func (s *Store) lockClientReadAuthority(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.authority.RLockContext(ctx)
}

// This private restriction is installed only after durable client authentication.
// It propagates through packet provenance checks without trusting request metadata.
type clientProjectReadKey struct{}

func resolvePacketAuthority(ctx context.Context, snapshot scopepolicy.Snapshot, principal string, selector *scopepolicy.Selector, operation string, now time.Time) (scopepolicy.Decision, error) {
	if project, restricted := ctx.Value(clientProjectReadKey{}).(string); restricted {
		if selector == nil || selector.CurrentProject != project {
			return scopepolicy.Decision{}, domain.Fail("policy_rejected", "client project differs")
		}
		return soloResolve(ctx, snapshot, soloVariantCapture, principal, selector, operation, now, true)
	}
	return soloResolve(ctx, snapshot, soloVariantCapture, principal, selector, operation, now, false)
}

// DeliverClientContextPacket never converts a client credential into unrestricted
// owner authority. The project comes from trusted remote composition and must
// match both the request and the grant. The sink must publish synchronously.
func (s *Store) DeliverClientContextPacket(ctx context.Context, token, project string, entry contextpolicy.Entry, profile retrieval.ContextProfile, sink func(context.Context, []byte) error) error {
	if project == "" || entry.Selector.CurrentProject != project || len(entry.Selector.RelatedScopes) != 0 {
		return domain.Fail("policy_rejected", "client context is restricted to its project")
	}
	return s.deliverContextPacket(ctx, "", token, project, entry, profile, sink)
}

// DeliverClientWorkingContext resumes only an exact-project durable recipe.
// Client authentication and dependency proofs share the publication transaction.
func (s *Store) DeliverClientWorkingContext(ctx context.Context, token, project string, request retrieval.WorkingContextResume, sink func(context.Context, []byte) error) error {
	if project == "" || request.Entry.Selector.CurrentProject != project || len(request.Entry.Selector.RelatedScopes) != 0 {
		return domain.Fail("policy_rejected", "client context is restricted to its project")
	}
	return s.deliverWorkingContext(ctx, "", token, project, request, sink)
}
