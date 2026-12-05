package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Delivery repositories keep the source reservation until the synchronous sink
// returns. Receipt values alone never confer publication authority.
type soloWithdrawalRepository interface {
	DeliverSoloWithdrawalPreview(context.Context, string, string, scopepolicy.Selector, string, domain.SoloWithdrawPreviewArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawPreviewReceipt) error) error
	DeliverSoloWithdrawalApply(context.Context, string, string, scopepolicy.Selector, string, domain.SoloApplyArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawalCommandReceipt) error) error
	DeliverSoloWithdrawalResume(context.Context, string, string, scopepolicy.Selector, string, domain.SoloResumeArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawalResumeReceipt) error) error
}
type soloClientWithdrawalRepository interface {
	DeliverSoloClientWithdrawalPreview(context.Context, string, scopepolicy.Selector, string, domain.SoloWithdrawPreviewArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawPreviewReceipt) error) error
	DeliverSoloClientWithdrawalApply(context.Context, string, scopepolicy.Selector, string, domain.SoloApplyArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawalCommandReceipt) error) error
	DeliverSoloClientWithdrawalResume(context.Context, string, scopepolicy.Selector, string, domain.SoloResumeArguments, scopepolicy.Admission, func(context.Context, domain.SoloWithdrawalResumeReceipt) error) error
}

func soloWithdrawalOperation(operation string) bool {
	switch operation {
	case "withdraw.preview", "withdraw.apply", "command.resume":
		return true
	}
	return false
}
func (s *AuthorizedService) deliverSoloWithdrawal(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if !soloWithdrawalOperation(p.Request.Operation) {
		return false, nil
	}
	repo, ok := s.repo.(soloWithdrawalRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo withdrawal repository is unavailable")
	}
	r := p.Request
	switch r.Operation {
	case "withdraw.preview":
		return true, repo.DeliverSoloWithdrawalPreview(ctx, identity, s.solo.binding, r.Selector, r.CommandID, p.Arguments.(domain.SoloWithdrawPreviewArguments), s.admitFinal, func(work context.Context, value domain.SoloWithdrawPreviewReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	case "withdraw.apply":
		return true, repo.DeliverSoloWithdrawalApply(ctx, identity, s.solo.binding, r.Selector, r.CommandID, p.Arguments.(domain.SoloApplyArguments), s.admitFinal, func(work context.Context, value domain.SoloWithdrawalCommandReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	case "command.resume":
		return true, repo.DeliverSoloWithdrawalResume(ctx, identity, s.solo.binding, r.Selector, r.CommandID, p.Arguments.(domain.SoloResumeArguments), s.admitFinal, func(work context.Context, value domain.SoloWithdrawalResumeReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	}
	return false, nil
}
func (s *ClientService) deliverSoloWithdrawal(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if !soloWithdrawalOperation(p.Request.Operation) {
		return false, nil
	}
	repo, ok := s.repo.(soloClientWithdrawalRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo client withdrawal repository is unavailable")
	}
	r := p.Request
	admit := (&AuthorizedService{policy: s.policy}).admitFinal
	switch r.Operation {
	case "withdraw.preview":
		return true, repo.DeliverSoloClientWithdrawalPreview(ctx, identity, r.Selector, r.CommandID, p.Arguments.(domain.SoloWithdrawPreviewArguments), admit, func(work context.Context, value domain.SoloWithdrawPreviewReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	case "withdraw.apply":
		return true, repo.DeliverSoloClientWithdrawalApply(ctx, identity, r.Selector, r.CommandID, p.Arguments.(domain.SoloApplyArguments), admit, func(work context.Context, value domain.SoloWithdrawalCommandReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	case "command.resume":
		return true, repo.DeliverSoloClientWithdrawalResume(ctx, identity, r.Selector, r.CommandID, p.Arguments.(domain.SoloResumeArguments), admit, func(work context.Context, value domain.SoloWithdrawalResumeReceipt) error {
			return soloPublish(work, value, current, sink)
		})
	}
	return false, nil
}
