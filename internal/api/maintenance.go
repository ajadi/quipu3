package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// MaintenanceRepository is implemented only by a Core store with the reviewed
// maintenance queue. The public service does not accept a caller-supplied owner.
type MaintenanceRepository interface {
	EnqueueMaintenance(context.Context, string, maintenance.Request, *maintenance.Registry, scopepolicy.Admission) (maintenance.Receipt, error)
	CancelMaintenance(context.Context, string, string, scopepolicy.Admission) (maintenance.Receipt, error)
	DeliverMaintenance(context.Context, string, string, func([]byte) error) error
	MaintenanceStats(context.Context, string, *scopepolicy.Selector, func([]byte) error) error
}

// NewAuthorizedMaintenance is used by trusted Core composition to bind an
// explicit process-local registry. NewAuthorized has no enabled queue surface.
func NewAuthorizedMaintenance(repo AuthorizedRepository, auth Authenticator, policy WritePolicy, registry *maintenance.Registry) (*AuthorizedService, error) {
	service, err := NewAuthorized(repo, auth, policy)
	if err != nil {
		return nil, err
	}
	if registry == nil {
		return nil, domain.Invalid("maintenance registry is required")
	}
	service.maintenance = registry
	return service, nil
}

func (s *AuthorizedService) maintenanceRepository() (MaintenanceRepository, error) {
	if s == nil || s.maintenance == nil {
		return nil, domain.Fail("unavailable", "maintenance queue is unavailable")
	}
	repo, ok := s.repo.(MaintenanceRepository)
	if !ok {
		return nil, domain.Fail("unavailable", "maintenance repository is unavailable")
	}
	return repo, nil
}

func (s *AuthorizedService) EnqueueMaintenance(ctx context.Context, request maintenance.Request) (maintenance.Receipt, error) {
	var zero maintenance.Receipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	repo, err := s.maintenanceRepository()
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Principal string              `json:"principal"`
		Request   maintenance.Request `json:"request"`
	}{principal, request}); err != nil {
		return zero, err
	}
	return repo.EnqueueMaintenance(ctx, principal, request, s.maintenance, s.admitFinal)
}

func (s *AuthorizedService) CancelMaintenance(ctx context.Context, id string) (maintenance.Receipt, error) {
	var zero maintenance.Receipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	repo, err := s.maintenanceRepository()
	if err != nil {
		return zero, err
	}
	return repo.CancelMaintenance(ctx, principal, id, s.admitFinal)
}

func (s *AuthorizedService) DeliverMaintenance(ctx context.Context, id string, sink func([]byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.maintenanceRepository()
	if err != nil {
		return err
	}
	return repo.DeliverMaintenance(ctx, principal, id, sink)
}

func (s *AuthorizedService) MaintenanceStats(ctx context.Context, selector *scopepolicy.Selector, sink func([]byte) error) error {
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.maintenanceRepository()
	if err != nil {
		return err
	}
	return repo.MaintenanceStats(ctx, principal, selector, sink)
}

// MaintenanceRunner binds the same policy admission to background transitions.
// It is deliberately explicit: constructing an AuthorizedService alone starts
// no worker and registers no handler.
func (s *AuthorizedService) MaintenanceRunner() (*maintenance.Runner, error) {
	repo, err := s.maintenanceRepository()
	if err != nil {
		return nil, err
	}
	worker, ok := repo.(maintenance.Repository)
	if !ok {
		return nil, domain.Fail("unavailable", "maintenance runner repository is unavailable")
	}
	return maintenance.NewRunner(worker, s.maintenance, s.admitFinal, time.Now), nil
}
