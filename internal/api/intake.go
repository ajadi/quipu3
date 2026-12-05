package api

import (
	"context"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// IntakeRepository is the durable admission and delivery surface of a Core.
type IntakeRepository interface {
	AdmitIntake(context.Context, string, intake.Parsed, time.Time) (intake.Receipt, error)
	ClaimIntake(context.Context, string, int, time.Duration, time.Time) ([]intake.Delivery, error)
	AckIntake(context.Context, string, []string, time.Time) (int, error)
	IntakeStats(context.Context) (intake.Stats, error)
}

func (s *Service) intakeRepository() (IntakeRepository, error) {
	repo, ok := s.repo.(IntakeRepository)
	if !ok {
		return nil, domain.Fail("not_available", "event intake is not available for this repository")
	}
	return repo, nil
}

// CheckIntakeEnvelope validates one activity envelope and applies policy (the
// default credential policy when nil) to its complete canonical form. It needs
// no repository, so an adapter can refuse input before opening any Core.
func CheckIntakeEnvelope(ctx context.Context, policy WritePolicy, raw []byte) (intake.Parsed, error) {
	var zero intake.Parsed
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if policy == nil {
		policy = CredentialPolicy{}
	}
	p, err := intake.Parse(raw)
	if err != nil {
		return zero, err
	}
	request, err := domain.NormalizeWrite(domain.WriteRequest{Scope: domain.Scope{Mode: "global"}, Content: string(p.Canonical)})
	if err != nil {
		return zero, err
	}
	checked, err := policy.Check(ctx, request)
	if err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(request, checked) {
		return zero, domain.Fail("policy_rejected", "policy cannot rewrite an intake envelope")
	}
	return p, nil
}

// Intake validates one activity envelope, applies WritePolicy to its complete
// canonical form and durably admits exactly that form for the authenticated
// source supplied by trusted composition. Refused input is never persisted.
func (s *Service) Intake(ctx context.Context, source string, raw []byte) (intake.Receipt, error) {
	var zero intake.Receipt
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	repo, err := s.intakeRepository()
	if err != nil {
		return zero, err
	}
	p, err := CheckIntakeEnvelope(ctx, s.policy, raw)
	if err != nil {
		return zero, err
	}
	return repo.AdmitIntake(ctx, source, p, time.Now())
}

// ClaimIntake leases undelivered events for one registered consumer.
func (s *Service) ClaimIntake(ctx context.Context, consumer string, limit int, lease time.Duration) ([]intake.Delivery, error) {
	repo, err := s.intakeRepository()
	if err != nil {
		return nil, err
	}
	return repo.ClaimIntake(ctx, consumer, limit, lease, time.Now())
}

// AckIntake acknowledges processed deliveries idempotently.
func (s *Service) AckIntake(ctx context.Context, consumer string, receipts []string) (int, error) {
	repo, err := s.intakeRepository()
	if err != nil {
		return 0, err
	}
	return repo.AckIntake(ctx, consumer, receipts, time.Now())
}

// IntakeStats reports admitted and undelivered counts without event content.
func (s *Service) IntakeStats(ctx context.Context) (intake.Stats, error) {
	repo, err := s.intakeRepository()
	if err != nil {
		return intake.Stats{}, err
	}
	return repo.IntakeStats(ctx)
}
