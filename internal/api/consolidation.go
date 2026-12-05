package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type consolidationRepository interface {
	PrepareConsolidation(context.Context, string, *scopepolicy.Selector, consolidation.Request, *maintenance.Registry) (consolidation.Request, error)
	EnqueueConsolidation(context.Context, string, *scopepolicy.Selector, consolidation.Request, *maintenance.Registry, scopepolicy.Admission) (consolidation.Receipt, error)
	DeliverConsolidation(context.Context, string, string, *maintenance.Registry, func([]byte) error) error
	ApplyConsolidation(context.Context, string, *scopepolicy.Selector, consolidation.Application, *maintenance.Registry, scopepolicy.Admission) (consolidation.ApplicationReceipt, error)
	CollectConsolidation(context.Context, string, consolidation.Trigger, int64, *maintenance.Registry) (consolidation.Request, int64, error)
}

type selectiveConsolidationRepository interface {
	SelectConsolidation(context.Context, string, *scopepolicy.Selector, consolidation.SelectionRequest, *maintenance.Registry, scopepolicy.Admission) (consolidation.SelectionReceipt, error)
}

func (s *AuthorizedService) SelectConsolidation(ctx context.Context, selector *scopepolicy.Selector, r consolidation.SelectionRequest) (consolidation.SelectionReceipt, error) {
	var zero consolidation.SelectionReceipt
	p, err := s.rebuildOwner(ctx)
	if err != nil {
		return zero, err
	}
	if err = consolidation.ValidateSelection(r); err != nil {
		return zero, err
	}
	if err = s.admit(ctx, r); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(selectiveConsolidationRepository)
	if !ok || s.maintenance == nil {
		return zero, domain.Fail("not_available", "selective consolidation is unavailable")
	}
	return repo.SelectConsolidation(ctx, p, selector, r, s.maintenance, s.admitFinal)
}

func (s *AuthorizedService) consolidationRepository() (consolidationRepository, error) {
	repo, ok := s.repo.(consolidationRepository)
	if !ok || s.maintenance == nil {
		return nil, domain.Fail("not_available", "consolidation is unavailable")
	}
	return repo, nil
}

func (s *AuthorizedService) PrepareConsolidation(ctx context.Context, selector *scopepolicy.Selector, r consolidation.Request) (consolidation.Request, error) {
	var zero consolidation.Request
	p, err := s.rebuildOwner(ctx)
	if err != nil {
		return zero, err
	}
	if err = consolidation.ValidateRequest(r, false); err != nil {
		return zero, err
	}
	repo, err := s.consolidationRepository()
	if err != nil {
		return zero, err
	}
	return repo.PrepareConsolidation(ctx, p, selector, r, s.maintenance)
}

func (s *AuthorizedService) EnqueueConsolidation(ctx context.Context, selector *scopepolicy.Selector, r consolidation.Request) (consolidation.Receipt, error) {
	var zero consolidation.Receipt
	p, err := s.rebuildOwner(ctx)
	if err != nil {
		return zero, err
	}
	if err = consolidation.ValidateRequest(r, true); err != nil {
		return zero, err
	}
	if err = s.admit(ctx, r); err != nil {
		return zero, err
	}
	repo, err := s.consolidationRepository()
	if err != nil {
		return zero, err
	}
	return repo.EnqueueConsolidation(ctx, p, selector, r, s.maintenance, s.admitFinal)
}

func (s *AuthorizedService) DeliverConsolidation(ctx context.Context, id string, sink func([]byte) error) error {
	p, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.consolidationRepository()
	if err != nil {
		return err
	}
	return repo.DeliverConsolidation(ctx, p, id, s.maintenance, sink)
}

func (s *AuthorizedService) ApplyConsolidation(ctx context.Context, selector *scopepolicy.Selector, r consolidation.Application) (consolidation.ApplicationReceipt, error) {
	var zero consolidation.ApplicationReceipt
	p, err := s.rebuildOwner(ctx)
	if err != nil {
		return zero, err
	}
	if err = consolidation.ValidateApplication(r); err != nil {
		return zero, err
	}
	if err = s.admit(ctx, r); err != nil {
		return zero, err
	}
	repo, err := s.consolidationRepository()
	if err != nil {
		return zero, err
	}
	return repo.ApplyConsolidation(ctx, p, selector, r, s.maintenance, s.admitFinal)
}

// Trusted composition must explicitly enable and start the timer. Each tick
// obtains current owner authentication and admission; it never accepts Knowledge.
func (s *AuthorizedService) ConsolidationScheduler(c consolidation.Trigger) (*consolidation.Scheduler, error) {
	if !c.Enabled {
		return consolidation.NewScheduler(c, nil)
	}
	if err := consolidation.ValidateTrigger(c); err != nil {
		return nil, err
	}
	repo, err := s.consolidationRepository()
	if err != nil {
		return nil, err
	}
	return consolidation.NewScheduler(c, func(ctx context.Context, config consolidation.Trigger, cursor int64) (consolidation.Receipt, int64, error) {
		p, err := s.rebuildOwner(ctx)
		if err != nil {
			return consolidation.Receipt{}, cursor, err
		}
		r, next, err := repo.CollectConsolidation(ctx, p, config, cursor, s.maintenance)
		if err != nil {
			return consolidation.Receipt{}, cursor, err
		}
		if r.ID == "" {
			return consolidation.Receipt{}, next, nil
		}
		receipt, err := s.EnqueueConsolidation(ctx, config.Selector, r)
		if err != nil {
			return consolidation.Receipt{}, cursor, err
		}
		return receipt, next, nil
	})
}
