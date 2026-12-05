package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type valueRevisionRepository interface {
	ReviseValue(context.Context, string, *scopepolicy.Selector, domain.ValueRevision, string, scopepolicy.Admission) (scopepolicy.Receipt, error)
}

// ReviseValue records a verified caller's new value and valid-time assertion.
// The original source act and content remain attached to the atom.
func (s *AuthorizedService) ReviseValue(ctx context.Context, selector *scopepolicy.Selector, request domain.ValueRevision) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	principal, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeValueRevision(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector `json:"selector"`
		Request  domain.ValueRevision  `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(valueRevisionRepository)
	if !ok {
		return zero, domain.Fail("not_available", "value revision is not available for this repository")
	}
	eventID, err := NewID()
	if err != nil {
		return zero, err
	}
	return repo.ReviseValue(ctx, principal, selector, request, eventID, func(ctx context.Context, candidate json.RawMessage) error {
		return s.admitFinal(ctx, candidate)
	})
}
