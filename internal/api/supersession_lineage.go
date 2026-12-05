package api

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type supersessionLineageRepository interface {
	PrepareSupersessionLineage(context.Context, string, *scopepolicy.Selector) (domain.SupersessionLineageReadAccess, error)
}

type queuedSupersessionLineage struct {
	access domain.SupersessionLineageReadAccess
}

func (a *queuedSupersessionLineage) Read(ctx context.Context, q domain.SupersessionLineageQuery) (domain.SupersessionLineageResult, error) {
	if err := ctx.Err(); err != nil {
		return domain.SupersessionLineageResult{}, err
	}
	q, err := domain.NormalizeSupersessionLineage(q)
	if err != nil {
		return domain.SupersessionLineageResult{}, err
	}
	return a.access.Read(ctx, q)
}

func (a *queuedSupersessionLineage) Publish(ctx context.Context, sink func(context.Context) error) error {
	return a.access.Publish(ctx, sink)
}

func (s *AuthorizedService) PrepareSupersessionLineage(ctx context.Context, selector *scopepolicy.Selector) (domain.SupersessionLineageReadAccess, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	repo, ok := s.repo.(supersessionLineageRepository)
	if !ok {
		return nil, domain.Fail("not_available", "supersession lineage is unavailable")
	}
	access, err := repo.PrepareSupersessionLineage(ctx, principal, selector)
	if err != nil {
		return nil, err
	}
	if nilSupersessionLineageAccess(access) {
		return nil, domain.Fail("not_available", "supersession lineage is unavailable")
	}
	return &queuedSupersessionLineage{access}, nil
}

func nilSupersessionLineageAccess(access domain.SupersessionLineageReadAccess) bool {
	if access == nil {
		return true
	}
	v := reflect.ValueOf(access)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// The sink honors actionCtx, finishes synchronously and does not retain payload or reenter Core.
func (s *AuthorizedService) DeliverSupersessionLineage(ctx context.Context, selector *scopepolicy.Selector, q domain.SupersessionLineageQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.PrepareSupersessionLineage(ctx, selector)
	if err != nil {
		return err
	}
	result, err := access.Read(ctx, q)
	if err != nil {
		return err
	}
	return access.Publish(ctx, func(actionCtx context.Context) error {
		if len(result.Nodes) > domain.SupersessionLineageMaxNodes || len(result.Edges) > domain.SupersessionLineageMaxEdges {
			return domain.Fail("not_available", "lineage response is unavailable")
		}
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if len(payload) > domain.SupersessionLineageMaxBytes {
			return domain.Fail("not_available", "lineage response is unavailable")
		}
		if err := actionCtx.Err(); err != nil {
			return err
		}
		if deadline, ok := actionCtx.Deadline(); !ok || !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return sink(actionCtx, payload)
	})
}
