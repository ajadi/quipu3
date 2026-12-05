package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The repository invokes the sink while its read lease is held; the page
// discloses only subjects the caller can read (store.ReviewSolo).
type soloReviewRepository interface {
	ReviewSolo(context.Context, string, scopepolicy.Selector, domain.SoloReviewArguments, func(domain.SoloReviewPage, time.Time) error) error
}

// deliverSoloReview serves the owner review listing; the caller has already
// required trusted owner authority (deliverSoloKnowledge).
func (s *AuthorizedService) deliverSoloReview(ctx context.Context, principal string, selector scopepolicy.Selector, args domain.SoloReviewArguments, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	repo, ok := s.repo.(soloReviewRepository)
	if !ok {
		return domain.Fail("not_available", "Solo review listing is unavailable for this repository")
	}
	return repo.ReviewSolo(ctx, principal, selector, args, soloInspectionSink[domain.SoloReviewPage](ctx, current, sink))
}
