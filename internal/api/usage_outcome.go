package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type usageOutcomeRepository interface {
	RecordUsageOutcome(context.Context, string, *scopepolicy.Selector, domain.UsageOutcome, scopepolicy.Admission, func(context.Context, string) error) (domain.UsageOutcomeReceipt, error)
}

// Reauthenticate at admission and acknowledgement; request fields never provide
// identity or owner authority. Check the caller even if a repository changes ctx.
func (s *AuthorizedService) usageOutcomeAuthority(ctx, caller context.Context, expected string, verified bool) (string, error) {
	current := func() error {
		for _, c := range []context.Context{caller, ctx} {
			if err := c.Err(); err != nil {
				return err
			}
			if deadline, ok := c.Deadline(); ok && !time.Now().Before(deadline) {
				return context.DeadlineExceeded
			}
		}
		return nil
	}
	if err := current(); err != nil {
		return "", err
	}
	actor, err := s.auth.Principal(ctx)
	if e := current(); e != nil {
		return "", e
	}
	if err != nil || !scopepolicy.Text(actor) || expected != "" && actor != expected {
		return "", domain.Fail("policy_rejected", "authenticated usage outcome identity is required")
	}
	if verified {
		owner, err := s.auth.Owner(ctx)
		if e := current(); e != nil {
			return "", e
		}
		if err != nil || !owner {
			return "", domain.Fail("policy_rejected", "authenticated owner authority is required for outcome verification")
		}
	}
	return actor, nil
}

func (s *AuthorizedService) prepareUsageOutcome(ctx context.Context, selector *scopepolicy.Selector, request domain.UsageOutcome) (string, domain.UsageOutcome, scopepolicy.Admission, func(context.Context, string) error, error) {
	actor, err := s.usageOutcomeAuthority(ctx, ctx, "", request.Verification != nil)
	if err != nil {
		return "", request, nil, nil, err
	}
	request, err = domain.NormalizeUsageOutcome(request)
	if err != nil {
		return "", request, nil, nil, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector `json:"selector"`
		Request  domain.UsageOutcome   `json:"request"`
	}{selector, request}); err != nil {
		return "", request, nil, nil, err
	}
	if _, err = s.usageOutcomeAuthority(ctx, ctx, actor, request.Verification != nil); err != nil {
		return "", request, nil, nil, err
	}
	authorize := func(work context.Context, expected string) error {
		if expected != actor {
			return domain.Fail("policy_rejected", "usage outcome identity changed")
		}
		_, e := s.usageOutcomeAuthority(work, ctx, actor, request.Verification != nil)
		return e
	}
	admit := func(work context.Context, candidate json.RawMessage) error {
		if e := authorize(work, actor); e != nil {
			return e
		}
		if e := s.admitFinal(work, candidate); e != nil {
			return e
		}
		return authorize(work, actor)
	}
	return actor, request, admit, authorize, nil
}

func (s *AuthorizedService) RecordUsageOutcome(ctx context.Context, selector *scopepolicy.Selector, request domain.UsageOutcome) (domain.UsageOutcomeReceipt, error) {
	var zero domain.UsageOutcomeReceipt
	actor, request, admit, authorize, err := s.prepareUsageOutcome(ctx, selector, request)
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(usageOutcomeRepository)
	if !ok {
		return zero, domain.Fail("not_available", "usage outcome recording is unavailable")
	}
	out, err := repo.RecordUsageOutcome(ctx, actor, selector, request, admit, authorize)
	if err != nil {
		return zero, err
	}
	if _, err = s.usageOutcomeAuthority(ctx, ctx, actor, request.Verification != nil); err != nil {
		return zero, err
	}
	return out, nil
}
