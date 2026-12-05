package api

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// PublicError excludes SQL, paths and input values from transport diagnostics.
func PublicError(err error) *domain.Error {
	var e *domain.Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &domain.Error{Code: "canceled", Message: "operation canceled"}
	}
	return &domain.Error{Code: "storage_error", Message: "storage operation failed"}
}

// AuthorizationChanged reports the Core's refusal of a decision that another
// commit made stale between its resolution and its use. Nothing was written
// or published under it; resolving again is the whole remedy.
func AuthorizationChanged(err error) bool {
	var e *domain.Error
	return errors.As(err, &e) && e.Code == "policy_rejected" && e.Message == "authorization changed; resolve again"
}
