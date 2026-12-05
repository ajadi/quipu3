package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Restore paths come from trusted server composition, never request arguments.
type SoloRestoreConfiguration struct{ Root string }

type soloRestoreConfigurationRepository interface{ ConfigureSoloRestore(string, string) error }
type soloRestoreApplyRepository interface {
	DeliverSoloRestoreApply(context.Context, string, string, scopepolicy.Selector, string, domain.SoloApplyArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloRestoreApplyReceipt) error) error
}

func (s *AuthorizedService) ConfigureSoloRestoreOperations(configuration SoloRestoreConfiguration) error {
	if s == nil || s.solo == nil || s.erasure == nil || s.erasure.journal == "" {
		return domain.Fail("not_available", "trusted Solo restore composition is unavailable")
	}
	repo, ok := s.repo.(soloRestoreConfigurationRepository)
	if !ok {
		return domain.Fail("not_available", "Solo restore repository is unavailable")
	}
	return repo.ConfigureSoloRestore(configuration.Root, s.erasure.journal)
}

func soloRestoreApplyBound(value domain.SoloRestoreApplyReceipt) bool {
	if value.Version != "solo-restore-apply/v1" || domain.ValidateSoloID(value.CommandID) != nil || domain.ValidateSoloID(value.PreviewID) != nil || domain.ValidateSoloID(value.ArtifactID) != nil || domain.ValidateSoloID(value.AuditID) != nil || value.CoreID == "" || !soloText(value.CoreID, 128) || value.Disposition != "unknown" || value.ReceiptCutoff < 0 || len(value.Uncertainty) == 0 || len(value.Uncertainty) > 64 {
		return false
	}
	for _, code := range value.Uncertainty {
		if code == "" || !soloText(code, 128) {
			return false
		}
	}
	return soloRestoreAdditionsBound(value.ArtifactSource, value.Snapshot, value.Validation)
}

func (s *AuthorizedService) deliverSoloRestoreApply(ctx context.Context, identity string, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	if s == nil || s.solo == nil || current == nil || sink == nil {
		return domain.Fail("not_available", "Solo restore apply delivery is unavailable")
	}
	args, ok := parsed.Arguments.(domain.SoloApplyArguments)
	if !ok || domain.ValidateSoloID(args.PreviewID) != nil || domain.ValidateSoloID(parsed.Request.CommandID) != nil {
		return domain.Invalid("exact restore preview and command UUIDs are required")
	}
	repo, ok := s.repo.(soloRestoreApplyRepository)
	if !ok {
		return domain.Fail("not_available", "Solo restore apply repository is unavailable")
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
	return repo.DeliverSoloRestoreApply(work, identity, s.solo.binding, parsed.Request.Selector, parsed.Request.CommandID, args, owner, s.admitFinal, func(lease context.Context, value domain.SoloRestoreApplyReceipt) error {
		if lease == nil {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		deadline, ok := lease.Deadline()
		if !ok {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		publish, stop := context.WithDeadline(work, deadline)
		defer stop()
		if !soloRestoreApplyBound(value) || value.CommandID != parsed.Request.CommandID || value.PreviewID != args.PreviewID {
			return domain.Fail("backpressure", "Solo restore apply exceeds bounded publication")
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
