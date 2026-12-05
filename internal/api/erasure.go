package api

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ErasureConfiguration is supplied by trusted composition. The public request
// cannot select an independently retained journal or provide an authority head.
type ErasureConfiguration struct {
	Journal string
}

type erasureComposition struct{ journal string }

type erasureRepository interface {
	Erase(context.Context, string, *scopepolicy.Selector, domain.ErasureRequest, string, func(context.Context, string) error, scopepolicy.Admission) (domain.ErasureAcknowledgement, error)
	ErasureProgress(context.Context, string, *scopepolicy.Selector, string, func(context.Context, string) error) (domain.ErasureProgress, error)
	AdvanceErasure(context.Context, string, *scopepolicy.Selector, string, string, func(context.Context, string) error, scopepolicy.Admission) (domain.ErasureProgress, error)
}

// NewAuthorizedErasure enables only a repository with the reviewed retained-ACK
// surface. Constructing the ordinary AuthorizedService leaves erasure disabled.
func NewAuthorizedErasure(repo AuthorizedRepository, auth Authenticator, policy WritePolicy, config ErasureConfiguration) (*AuthorizedService, error) {
	s, err := NewAuthorized(repo, auth, policy)
	if err != nil {
		return nil, err
	}
	if config.Journal == "" || len(config.Journal) > 4096 || strings.TrimSpace(config.Journal) != config.Journal || !utf8.ValidString(config.Journal) || strings.IndexFunc(config.Journal, unicode.IsControl) >= 0 {
		return nil, domain.Invalid("a bounded configured erasure journal is required")
	}
	if _, ok := repo.(erasureRepository); !ok {
		return nil, domain.Fail("not_available", "erasure repository is unavailable")
	}
	s.erasure = &erasureComposition{journal: config.Journal}
	return s, nil
}

func (s *AuthorizedService) erasureRepository() (erasureRepository, error) {
	if s == nil || s.erasure == nil {
		return nil, domain.Fail("not_available", "erasure is not configured")
	}
	repo, ok := s.repo.(erasureRepository)
	if !ok {
		return nil, domain.Fail("not_available", "erasure repository is unavailable")
	}
	return repo, nil
}

// Deadline checks also cover a context whose cancellation notification has not
// yet caught up with its actual deadline.
func erasureContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (s *AuthorizedService) erasureOwner(ctx, caller context.Context, expected string) (string, error) {
	current := func() error {
		if err := erasureContext(caller); err != nil {
			return err
		}
		return erasureContext(ctx)
	}
	if err := current(); err != nil {
		return "", err
	}
	principal, err := s.auth.Principal(ctx)
	if e := current(); e != nil {
		return "", e
	}
	if err != nil || !scopepolicy.Text(principal) || expected != "" && principal != expected {
		return "", domain.Fail("policy_rejected", "authenticated erasure identity is required")
	}
	owner, err := s.auth.Owner(ctx)
	if e := current(); e != nil {
		return "", e
	}
	if err != nil || !owner {
		return "", domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	return principal, nil
}

func (s *AuthorizedService) erasureOwnerCallback(caller context.Context, principal string) func(context.Context, string) error {
	return func(ctx context.Context, expected string) error {
		if err := erasureContext(caller); err != nil {
			return err
		}
		if err := erasureContext(ctx); err != nil {
			return err
		}
		if expected != principal {
			return domain.Fail("policy_rejected", "erasure owner identity changed")
		}
		_, err := s.erasureOwner(ctx, caller, principal)
		return err
	}
}

// Erase returns only the repository's independently retained acknowledgement.
// Store owns normalization, admission, deletion and retention as one operation.
func (s *AuthorizedService) Erase(ctx context.Context, selector *scopepolicy.Selector, request domain.ErasureRequest) (domain.ErasureAcknowledgement, error) {
	var zero domain.ErasureAcknowledgement
	repo, err := s.erasureRepository()
	if err != nil {
		return zero, err
	}
	principal, err := s.erasureOwner(ctx, ctx, "")
	if err != nil {
		return zero, err
	}
	owner := s.erasureOwnerCallback(ctx, principal)
	ack, err := repo.Erase(ctx, principal, selector, request, s.erasure.journal, owner, s.admitFinal)
	if err != nil {
		return zero, err
	}
	if err = owner(ctx, principal); err != nil {
		return zero, err
	}
	return ack, nil
}

func (s *AuthorizedService) ErasureProgress(ctx context.Context, selector *scopepolicy.Selector, commandID string) (domain.ErasureProgress, error) {
	var zero domain.ErasureProgress
	repo, err := s.erasureRepository()
	if err != nil {
		return zero, err
	}
	principal, err := s.erasureOwner(ctx, ctx, "")
	if err != nil {
		return zero, err
	}
	owner := s.erasureOwnerCallback(ctx, principal)
	progress, err := repo.ErasureProgress(ctx, principal, selector, commandID, owner)
	if err != nil {
		return zero, err
	}
	if err = owner(ctx, principal); err != nil {
		return zero, err
	}
	return progress, nil
}

func (s *AuthorizedService) AdvanceErasure(ctx context.Context, selector *scopepolicy.Selector, commandID string) (domain.ErasureProgress, error) {
	var zero domain.ErasureProgress
	repo, err := s.erasureRepository()
	if err != nil {
		return zero, err
	}
	principal, err := s.erasureOwner(ctx, ctx, "")
	if err != nil {
		return zero, err
	}
	owner := s.erasureOwnerCallback(ctx, principal)
	progress, err := repo.AdvanceErasure(ctx, principal, selector, commandID, s.erasure.journal, owner, s.admitFinal)
	if err != nil {
		return zero, err
	}
	if err = owner(ctx, principal); err != nil {
		return zero, err
	}
	return progress, nil
}
