package api

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type capturedSupersessionRepository interface {
	PrepareCapturedSupersession(context.Context, string, *scopepolicy.Selector, domain.CapturedSupersessionQuery) (domain.CapturedSupersessionReadAccess, error)
}

type queuedCapturedSupersession struct {
	access domain.CapturedSupersessionReadAccess
}

func capturedAPIContextCurrent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (a *queuedCapturedSupersession) Read(ctx context.Context) (domain.CapturedSupersessionResult, error) {
	if err := capturedAPIContextCurrent(ctx); err != nil {
		return domain.CapturedSupersessionResult{}, err
	}
	return a.access.Read(ctx)
}

func (a *queuedCapturedSupersession) Publish(ctx context.Context, sink func(context.Context) error) error {
	if err := capturedAPIContextCurrent(ctx); err != nil {
		return err
	}
	return a.access.Publish(ctx, sink)
}

func (s *AuthorizedService) PrepareCapturedSupersession(ctx context.Context, selector *scopepolicy.Selector, q domain.CapturedSupersessionQuery) (domain.CapturedSupersessionReadAccess, error) {
	if err := capturedAPIContextCurrent(ctx); err != nil {
		return nil, err
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	if err = capturedAPIContextCurrent(ctx); err != nil {
		return nil, err
	}
	q, err = domain.NormalizeCapturedSupersession(q)
	if err != nil {
		return nil, err
	}
	repo, ok := s.repo.(capturedSupersessionRepository)
	if !ok {
		return nil, domain.Fail("not_available", "captured supersession is unavailable")
	}
	access, err := repo.PrepareCapturedSupersession(ctx, principal, selector, q)
	if err != nil {
		return nil, err
	}
	if err = capturedAPIContextCurrent(ctx); err != nil {
		return nil, err
	}
	if access == nil {
		return nil, domain.Fail("not_available", "captured supersession is unavailable")
	}
	v := reflect.ValueOf(access)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return nil, domain.Fail("not_available", "captured supersession is unavailable")
		}
	}
	return &queuedCapturedSupersession{access}, nil
}

// The synchronous sink honors actionCtx, does not retain payload and never reenters Core.
func (s *AuthorizedService) DeliverCapturedSupersession(ctx context.Context, selector *scopepolicy.Selector, q domain.CapturedSupersessionQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.PrepareCapturedSupersession(ctx, selector, q)
	if err != nil {
		return err
	}
	result, err := access.Read(ctx)
	if err != nil {
		return err
	}
	return access.Publish(ctx, func(actionCtx context.Context) error {
		if err := capturedAPIContextCurrent(actionCtx); err != nil {
			return err
		}
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if len(payload) > domain.CapturedSupersessionMaxBytes {
			return domain.Fail("not_available", "captured supersession response is unavailable")
		}
		if err := capturedAPIContextCurrent(actionCtx); err != nil {
			return err
		}
		if _, ok := actionCtx.Deadline(); !ok {
			return context.DeadlineExceeded
		}
		return sink(actionCtx, payload)
	})
}
