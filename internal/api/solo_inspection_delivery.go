package api

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Inspection repositories invoke the sink while the serving lease is held.
// Returned values alone never authorize publication.
type soloInspectionRepository interface {
	ExplainSolo(context.Context, string, scopepolicy.Selector, domain.SoloExplainArguments, func(domain.SoloExplanation, time.Time) error) (domain.SoloExplanation, error)
	HistorySolo(context.Context, string, scopepolicy.Selector, domain.SoloHistoryArguments, func(domain.SoloHistoryPage, time.Time) error) (domain.SoloHistoryPage, error)
	DiffSolo(context.Context, string, scopepolicy.Selector, domain.SoloDiffArguments, func(domain.SoloDiffPage, time.Time) error) (domain.SoloDiffPage, error)
}
type soloClientInspectionRepository interface {
	ExplainSoloClient(context.Context, string, scopepolicy.Selector, domain.SoloExplainArguments, func(domain.SoloExplanation, time.Time) error) (domain.SoloExplanation, error)
	HistorySoloClient(context.Context, string, scopepolicy.Selector, domain.SoloHistoryArguments, func(domain.SoloHistoryPage, time.Time) error) (domain.SoloHistoryPage, error)
	DiffSoloClient(context.Context, string, scopepolicy.Selector, domain.SoloDiffArguments, func(domain.SoloDiffPage, time.Time) error) (domain.SoloDiffPage, error)
}

func soloInspectionSink[T any](ctx context.Context, current func(context.Context) error, sink func(context.Context, []byte) error) func(T, time.Time) error {
	return func(value T, expires time.Time) error {
		if expires.IsZero() {
			return domain.Fail("policy_rejected", "Solo inspection lease deadline is missing")
		}
		work, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		return soloPublish(work, value, current, sink)
	}
}

func (s *AuthorizedService) deliverSoloInspection(ctx context.Context, identity string, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	switch parsed.Arguments.(type) {
	case domain.SoloExplainArguments, domain.SoloHistoryArguments, domain.SoloDiffArguments:
	default:
		return false, nil
	}
	repo, ok := s.repo.(soloInspectionRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo inspection repository is unavailable")
	}
	switch args := parsed.Arguments.(type) {
	case domain.SoloExplainArguments:
		_, err := repo.ExplainSolo(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloExplanation](ctx, current, sink))
		return true, err
	case domain.SoloHistoryArguments:
		_, err := repo.HistorySolo(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloHistoryPage](ctx, current, sink))
		return true, err
	case domain.SoloDiffArguments:
		_, err := repo.DiffSolo(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloDiffPage](ctx, current, sink))
		return true, err
	}
	return false, nil
}

func (s *ClientService) deliverSoloInspection(ctx context.Context, identity string, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	switch parsed.Arguments.(type) {
	case domain.SoloExplainArguments, domain.SoloHistoryArguments, domain.SoloDiffArguments:
	default:
		return false, nil
	}
	repo, ok := s.repo.(soloClientInspectionRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo inspection repository is unavailable")
	}
	switch args := parsed.Arguments.(type) {
	case domain.SoloExplainArguments:
		_, err := repo.ExplainSoloClient(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloExplanation](ctx, current, sink))
		return true, err
	case domain.SoloHistoryArguments:
		_, err := repo.HistorySoloClient(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloHistoryPage](ctx, current, sink))
		return true, err
	case domain.SoloDiffArguments:
		_, err := repo.DiffSoloClient(ctx, identity, parsed.Request.Selector, args, soloInspectionSink[domain.SoloDiffPage](ctx, current, sink))
		return true, err
	}
	return false, nil
}
