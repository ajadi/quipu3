package store

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// RecordUsageOutcome requires trusted admission and caller authority callbacks.
// Transport acknowledgements must use DeliverUsageOutcome to fence publication.
func (s *Store) RecordUsageOutcome(ctx context.Context, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, admit scopepolicy.Admission, authorize func(context.Context, string) error) (domain.UsageOutcomeReceipt, error) {
	return s.recordUsageOutcome(ctx, actor, selector, request, admit, authorize)
}

// DeliverUsageOutcome publishes synchronously under the authority fence. The
// bounded sink must not reenter Store or retain content for later publication.
func (s *Store) DeliverUsageOutcome(ctx context.Context, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, admit scopepolicy.Admission, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	return s.deliverUsageOutcome(ctx, actor, selector, request, admit, authorize, sink)
}

// DeliverUsageOutcomeEvaluation applies the same publication fence to reads.
func (s *Store) DeliverUsageOutcomeEvaluation(ctx context.Context, actor string, selector *scopepolicy.Selector, query domain.UsagePolicyQuery, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	return s.deliverUsageOutcomeEvaluation(ctx, actor, selector, query, authorize, sink)
}
