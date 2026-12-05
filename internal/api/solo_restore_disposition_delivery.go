package api

import (
	"context"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type soloRestoreDispositionRepository interface {
	DeliverSoloRestoreDisposition(context.Context, string, string, scopepolicy.Selector, string, domain.SoloRestoreDispositionArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloRestoreDispositionReceipt) error) error
}

func soloRestoreDispositionBound(value domain.SoloRestoreDispositionReceipt) bool {
	if value.Version != "solo-restore-disposition/v1" || domain.ValidateSoloID(value.CommandID) != nil || domain.ValidateSoloID(value.RestoreCommandID) != nil || value.ArtifactID != value.CommandID || domain.ValidateSoloID(value.AuditID) != nil || value.CoreID == "" || !soloText(value.CoreID, 128) || (value.Decision != "quarantine" && value.Decision != "reset_grants") || value.ReceiptCutoff < 0 || len(value.Uncertainty) == 0 || len(value.Uncertainty) > 64 {
		return false
	}
	for _, code := range value.Uncertainty {
		if code == "" || !soloText(code, 128) {
			return false
		}
	}
	return true
}

func (s *AuthorizedService) deliverSoloRestoreDisposition(ctx context.Context, identity string, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	if s == nil || s.solo == nil || current == nil || sink == nil {
		return domain.Fail("not_available", "Solo restore disposition delivery is unavailable")
	}
	args, ok := parsed.Arguments.(domain.SoloRestoreDispositionArguments)
	if !ok || domain.ValidateSoloID(args.RestoreCommandID) != nil || domain.ValidateSoloID(parsed.Request.CommandID) != nil || parsed.Request.CommandID == args.RestoreCommandID || (args.Decision != "quarantine" && args.Decision != "reset_grants") || !soloText(args.Reason, 2048) || strings.TrimSpace(args.Reason) == "" {
		return domain.Invalid("exact recovery UUIDs, decision and bounded reason are required")
	}
	repo, ok := s.repo.(soloRestoreDispositionRepository)
	if !ok {
		return domain.Fail("not_available", "Solo restore disposition repository is unavailable")
	}
	work, cancel := context.WithTimeoutCause(ctx, domain.SoloRestoreBudget, domain.ErrSoloRequestBudget)
	defer cancel()
	owner := func(call context.Context, expected string) error {
		if expected != identity {
			return domain.Fail("policy_rejected", "Solo restore owner identity changed")
		}
		if err := current(call); err != nil {
			return err
		}
		_, err := s.erasureOwner(call, work, identity)
		return err
	}
	publication := func(call context.Context) error { return owner(call, identity) }
	if err := publication(work); err != nil {
		return err
	}
	return repo.DeliverSoloRestoreDisposition(work, identity, s.solo.binding, parsed.Request.Selector, parsed.Request.CommandID, args, owner, s.admitFinal, func(lease context.Context, value domain.SoloRestoreDispositionReceipt) error {
		if lease == nil {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		deadline, ok := lease.Deadline()
		if !ok {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		publish, stop := context.WithDeadline(work, deadline)
		defer stop()
		if !soloRestoreDispositionBound(value) || value.CommandID != parsed.Request.CommandID || value.RestoreCommandID != args.RestoreCommandID || value.Decision != args.Decision {
			return domain.Fail("backpressure", "Solo restore disposition exceeds bounded publication")
		}
		fence := func(call context.Context) error {
			if err := erasureContext(lease); err != nil {
				return err
			}
			return publication(call)
		}
		return soloPublish(publish, value, fence, sink)
	})
}
