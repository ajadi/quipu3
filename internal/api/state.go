package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// StateRepository keeps state admission, projection and publication at the
// local Core authority. Transport clients cannot supply the principal.
type StateRepository interface {
	AdmitAuthorizedState(context.Context, string, intake.Parsed, string, time.Time) (intake.Receipt, error)
	ProcessNextState(context.Context, time.Time, scopepolicy.Admission) (intake.StateStep, error)
	DeliverState(context.Context, string, string, string, string, int64, time.Time, func(intake.StateView) error) error
	RebuildState(context.Context, string, scopepolicy.Admission) (int, error)
}

func (s *AuthorizedService) stateRepository() (StateRepository, error) {
	repo, ok := s.repo.(StateRepository)
	if !ok {
		return nil, domain.Fail("not_available", "state projections are unavailable")
	}
	return repo, nil
}

// AdmitState binds a validated event to the verified principal in one Core.
func (s *AuthorizedService) AdmitState(ctx context.Context, source string, raw []byte) (intake.Receipt, error) {
	var zero intake.Receipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	repo, err := s.stateRepository()
	if err != nil {
		return zero, err
	}
	parsed, err := CheckIntakeEnvelope(ctx, s.policy, raw)
	if err != nil {
		return zero, err
	}
	if parsed.Envelope.EventType != "state.change/1" {
		return zero, domain.Invalid("state.change/1 is required")
	}
	if err = s.admit(ctx, struct {
		Principal string `json:"principal"`
		Source    string `json:"source"`
		Envelope  string `json:"envelope"`
	}{principal, source, string(parsed.Canonical)}); err != nil {
		return zero, err
	}
	return repo.AdmitAuthorizedState(ctx, source, parsed, principal, time.Now().UTC())
}

func (s *AuthorizedService) stateOwner(ctx context.Context) error {
	if _, err := s.principal(ctx); err != nil {
		return err
	}
	owner, err := s.auth.Owner(ctx)
	if err != nil || !owner {
		return domain.Fail("policy_rejected", "authenticated owner authority is required for state processing")
	}
	return nil
}

// ProcessNextState handles one contiguous intake sequence, including no-op
// non-state events. It returns a zero step when the processed head has caught up.
func (s *AuthorizedService) ProcessNextState(ctx context.Context) (intake.StateStep, error) {
	if err := s.stateOwner(ctx); err != nil {
		return intake.StateStep{}, err
	}
	repo, err := s.stateRepository()
	if err != nil {
		return intake.StateStep{}, err
	}
	if current, ok := repo.(interface {
		ProcessNextStateAs(context.Context, string, time.Time, scopepolicy.Admission) (intake.StateStep, error)
	}); ok {
		principal, e := s.principal(ctx)
		if e != nil {
			return intake.StateStep{}, e
		}
		return current.ProcessNextStateAs(ctx, principal, time.Now().UTC(), s.admitFinal)
	}
	return repo.ProcessNextState(ctx, time.Now().UTC(), s.admitFinal)
}

// DeliverState publishes only while the fresh project grant is fenced.
func (s *AuthorizedService) DeliverState(ctx context.Context, project, kind, entityID string, sequence int64, sink func(intake.StateView) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.stateRepository()
	if err != nil {
		return err
	}
	return repo.DeliverState(ctx, principal, project, kind, entityID, sequence, time.Now().UTC(), sink)
}

// RebuildState is an owner-only repair from retained admitted events and
// immutable effects. It never redecides historical authorization outcomes.
func (s *AuthorizedService) RebuildState(ctx context.Context) (int, error) {
	if err := s.stateOwner(ctx); err != nil {
		return 0, err
	}
	repo, err := s.stateRepository()
	if err != nil {
		return 0, err
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return 0, err
	}
	return repo.RebuildState(ctx, principal, s.admitFinal)
}
