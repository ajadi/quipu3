package api

import (
	"context"
	"sync"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloSessionHandle remembers, for one client connection, the Solo session
// that connection began. Trusted composition creates one per MCP session and
// carries it in the context of that session's calls (WithSoloSession); the
// service then enrolls the connection's own writes in it. The service-wide
// record of the latest begin (soloOperationsComposition.begun) stays what it
// was: it selects the session integrity runs under. A handle is process-local
// and never read from a request, so a write that arrives without one, or in a
// process that delivered no begin, behaves exactly as it always did.
type SoloSessionHandle struct {
	mu       sync.Mutex
	sessions map[soloIntegritySessionKey]string
}

func NewSoloSessionHandle() *SoloSessionHandle {
	return &SoloSessionHandle{sessions: map[soloIntegritySessionKey]string{}}
}

type soloSessionHandleKey struct{}

// WithSoloSession attaches the connection's handle to ctx.
func WithSoloSession(ctx context.Context, h *SoloSessionHandle) context.Context {
	if h == nil {
		return ctx
	}
	return context.WithValue(ctx, soloSessionHandleKey{}, h)
}

func soloSessionOf(ctx context.Context) *SoloSessionHandle {
	h, _ := ctx.Value(soloSessionHandleKey{}).(*SoloSessionHandle)
	return h
}

// begun records the session a delivered begin returned for this connection,
// including the replay of an earlier begin, which selects that session again.
func (h *SoloSessionHandle) begun(principal, project, session string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessions[soloIntegritySessionKey{principal, project}] = session
}

func (h *SoloSessionHandle) current(principal, project string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[soloIntegritySessionKey{principal, project}]
}

// soloEnrollment is the trusted enrollment of a write by principal in the
// session its connection began, or nil when there is none. Whether that
// session still takes effects is decided by the repository in the write's own
// transaction (a sealed session takes none).
func (s *AuthorizedService) soloEnrollment(ctx context.Context, principal string, selector *scopepolicy.Selector) *scopepolicy.SoloEnrollment {
	h := soloSessionOf(ctx)
	if s == nil || s.solo == nil || h == nil || selector == nil {
		return nil
	}
	session := h.current(principal, selector.CurrentProject)
	if session == "" {
		return nil
	}
	return &scopepolicy.SoloEnrollment{SessionID: session, Binding: s.solo.binding, Selector: *selector}
}

// create commits c, enrolled in its connection's session when there is one.
// A repository that cannot enroll fails closed rather than storing a write
// the session's withdrawal would silently omit.
func (s *AuthorizedService) create(ctx context.Context, access scopepolicy.Access, c scopepolicy.Creation, enroll *scopepolicy.SoloEnrollment) (scopepolicy.Receipt, error) {
	if enroll == nil {
		return access.Create(ctx, c, s.admitFinal)
	}
	enrolling, ok := access.(scopepolicy.EnrolledCreator)
	if !ok {
		return scopepolicy.Receipt{}, domain.Fail("not_available", "Solo session enrollment is unavailable for this repository")
	}
	return enrolling.CreateEnrolled(ctx, c, *enroll, s.admitFinal)
}
