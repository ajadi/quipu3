package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Repositories own the authority/erasure fence through the synchronous sink and
// acknowledgement. They must call authorize at publication and after the sink.
type usageOutcomeDeliveryRepository interface {
	DeliverUsageOutcome(context.Context, string, *scopepolicy.Selector, domain.UsageOutcome, scopepolicy.Admission, func(context.Context, string) error, func(context.Context, []byte) error) error
}

type usageEvaluationDeliveryRepository interface {
	DeliverUsageOutcomeEvaluation(context.Context, string, *scopepolicy.Selector, domain.UsagePolicyQuery, func(context.Context, string) error, func(context.Context, []byte) error) error
}

// Do not implement delivery by returning RecordUsageOutcome's receipt and writing
// it later: that would move the actual transport write outside the Store fence.
func (s *AuthorizedService) DeliverUsageOutcome(ctx context.Context, selector *scopepolicy.Selector, request domain.UsageOutcome, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a usage receipt publication sink is required")
	}
	actor, request, admit, authorize, err := s.prepareUsageOutcome(ctx, selector, request)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(usageOutcomeDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "usage outcome delivery is unavailable")
	}
	if err = repo.DeliverUsageOutcome(ctx, actor, selector, request, admit, authorize, s.usageSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}

func (s *AuthorizedService) DeliverUsageOutcomeEvaluation(ctx context.Context, selector *scopepolicy.Selector, query domain.UsagePolicyQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a usage evaluation publication sink is required")
	}
	actor, err := s.usageOutcomeAuthority(ctx, ctx, "", false)
	if err != nil {
		return err
	}
	query, err = domain.NormalizeUsagePolicyQuery(query)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(usageEvaluationDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "usage outcome evaluation is unavailable")
	}
	authorize := func(work context.Context, expected string) error {
		if expected != actor {
			return domain.Fail("policy_rejected", "usage evaluation identity changed")
		}
		_, err := s.usageOutcomeAuthority(work, ctx, actor, false)
		return err
	}
	if err = repo.DeliverUsageOutcomeEvaluation(ctx, actor, selector, query, authorize, s.usageSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}

func (s *AuthorizedService) usageSink(actor string, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) func(context.Context, []byte) error {
	return func(work context.Context, payload []byte) error {
		if err := authorize(work, actor); err != nil {
			return err
		}
		if len(payload) > domain.MaxKnowledgeOutput {
			return domain.Fail("not_available", "usage publication exceeds its output budget")
		}
		if err := sink(work, payload); err != nil {
			return err
		}
		return authorize(work, actor)
	}
}
