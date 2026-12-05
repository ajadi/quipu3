package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type temporalRepository interface {
	ReviseTemporal(context.Context, string, *scopepolicy.Selector, domain.TemporalRevision, scopepolicy.Admission) (domain.TemporalReceipt, error)
	DeliverTemporal(context.Context, string, *scopepolicy.Selector, domain.TemporalQuery, func([]byte) error) error
	DeliverTemporalStats(context.Context, string, *scopepolicy.Selector, func([]byte) error) error
	ScheduleReverification(context.Context, string, *scopepolicy.Selector, domain.TemporalReviewRequest, *maintenance.Registry, scopepolicy.Admission) (domain.TemporalReviewReceipt, error)
}

func (s *AuthorizedService) temporalRepository() (temporalRepository, error) {
	repo, ok := s.repo.(temporalRepository)
	if !ok {
		return nil, domain.Fail("not_available", "temporal assertions are not available for this repository")
	}
	return repo, nil
}

func (s *AuthorizedService) ReviseTemporal(ctx context.Context, selector *scopepolicy.Selector, request domain.TemporalRevision) (domain.TemporalReceipt, error) {
	var zero domain.TemporalReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeTemporalRevision(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector   `json:"selector"`
		Request  domain.TemporalRevision `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.temporalRepository()
	if err != nil {
		return zero, err
	}
	return repo.ReviseTemporal(ctx, principal, selector, request, s.admitFinal)
}

func (s *AuthorizedService) DeliverTemporal(ctx context.Context, selector *scopepolicy.Selector, query domain.TemporalQuery, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("a temporal publication sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	query, err = domain.NormalizeTemporalQuery(query)
	if err != nil {
		return err
	}
	repo, err := s.temporalRepository()
	if err != nil {
		return err
	}
	return repo.DeliverTemporal(ctx, principal, selector, query, sink)
}

func (s *AuthorizedService) ScheduleReverification(ctx context.Context, selector *scopepolicy.Selector, request domain.TemporalReviewRequest) (domain.TemporalReviewReceipt, error) {
	var zero domain.TemporalReviewReceipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	if s.maintenance == nil {
		return zero, domain.Fail("not_available", "maintenance is not configured")
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector        `json:"selector"`
		Request  domain.TemporalReviewRequest `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, err := s.temporalRepository()
	if err != nil {
		return zero, err
	}
	return repo.ScheduleReverification(ctx, principal, selector, request, s.maintenance, func(ctx context.Context, candidate json.RawMessage) error {
		return s.admitFinal(ctx, candidate)
	})
}

func (s *AuthorizedService) DeliverTemporalStats(ctx context.Context, selector *scopepolicy.Selector, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("a temporal statistics sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.temporalRepository()
	if err != nil {
		return err
	}
	return repo.DeliverTemporalStats(ctx, principal, selector, sink)
}
