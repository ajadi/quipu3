package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type representationRepository interface {
	BuildRepresentation(context.Context, string, *scopepolicy.Selector, domain.RepresentationBuild, scopepolicy.Admission) (domain.RepresentationReceipt, error)
	DeliverRepresentation(context.Context, string, *scopepolicy.Selector, domain.RepresentationQuery, func(context.Context, []byte) error) error
}

func (s *AuthorizedService) BuildRepresentation(ctx context.Context, selector *scopepolicy.Selector, request domain.RepresentationBuild) (domain.RepresentationReceipt, error) {
	var zero domain.RepresentationReceipt
	actor, err := s.principal(ctx)
	if err != nil {
		return zero, err
	}
	request, err = domain.NormalizeRepresentationBuild(request)
	if err != nil {
		return zero, err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector      `json:"selector"`
		Request  domain.RepresentationBuild `json:"request"`
	}{selector, request}); err != nil {
		return zero, err
	}
	repo, ok := s.repo.(representationRepository)
	if !ok {
		return zero, domain.Fail("not_available", "representations are unavailable")
	}
	return repo.BuildRepresentation(ctx, actor, selector, request, s.admitFinal)
}

// The sink consumes synchronously, honors its context and must not reenter Store.
func (s *AuthorizedService) DeliverRepresentation(ctx context.Context, selector *scopepolicy.Selector, query domain.RepresentationQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a representation publication sink is required")
	}
	actor, err := s.principal(ctx)
	if err != nil {
		return err
	}
	query, err = domain.NormalizeRepresentationQuery(query)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(representationRepository)
	if !ok {
		return domain.Fail("not_available", "representations are unavailable")
	}
	return repo.DeliverRepresentation(ctx, actor, selector, query, sink)
}
