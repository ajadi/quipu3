package api

import (
	"context"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type soloRebuildPreviewRepository interface {
	DeliverSoloRebuildPreview(context.Context, string, string, scopepolicy.Selector, string, domain.SoloRebuildPreviewArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloRebuildPreviewReceipt) error) error
}

type soloRebuildApplyRepository interface {
	DeliverSoloRebuildApply(context.Context, string, string, scopepolicy.Selector, string, domain.SoloApplyArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloRebuildApplyReceipt) error) error
}

func (s *AuthorizedService) deliverSoloRebuild(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if p.Request.Operation != "rebuild.preview" && p.Request.Operation != "rebuild.apply" {
		return false, nil
	}
	if s == nil || s.solo == nil || current == nil || sink == nil {
		return true, domain.Fail("not_available", "Solo rebuild delivery is unavailable")
	}
	work, cancel := context.WithTimeoutCause(ctx, domain.SoloRequestBudget, domain.ErrSoloRequestBudget)
	defer cancel()
	owner := func(call context.Context, expected string) error {
		if expected != identity {
			return domain.Fail("policy_rejected", "Solo rebuild owner identity changed")
		}
		if err := current(call); err != nil {
			return err
		}
		_, err := s.erasureOwner(call, work, identity)
		return err
	}
	publication := func(call context.Context) error { return owner(call, identity) }
	if err := publication(work); err != nil {
		return true, err
	}
	if domain.ValidateSoloID(p.Request.CommandID) != nil {
		return true, domain.Invalid("an exact rebuild command UUID is required")
	}
	if p.Request.Operation == "rebuild.preview" {
		args, ok := p.Arguments.(domain.SoloRebuildPreviewArguments)
		if !ok || domain.ValidateSoloID(args.JobID) != nil || !domain.SoloRebuildSubsystems(args.Subsystems) {
			return true, domain.Invalid("an exact rebuild job UUID and supported derived subsystems are required")
		}
		repo, ok := s.repo.(soloRebuildPreviewRepository)
		if !ok {
			return true, domain.Fail("not_available", "Solo rebuild preview repository is unavailable")
		}
		return true, repo.DeliverSoloRebuildPreview(work, identity, s.solo.binding, p.Request.Selector, p.Request.CommandID, args, owner, s.admitFinal, func(lease context.Context, value domain.SoloRebuildPreviewReceipt) error {
			if !soloRebuildPreviewBound(value) || value.CommandID != p.Request.CommandID || value.JobID != args.JobID || !slices.Equal(value.Subsystems, args.Subsystems) {
				return domain.Fail("backpressure", "Solo rebuild preview exceeds bounded publication")
			}
			return soloRebuildPublish(work, lease, value.ExpiresAt, value, publication, sink)
		})
	}
	args, ok := p.Arguments.(domain.SoloApplyArguments)
	if !ok || domain.ValidateSoloID(args.PreviewID) != nil {
		return true, domain.Invalid("an exact rebuild preview UUID is required")
	}
	repo, ok := s.repo.(soloRebuildApplyRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo rebuild apply repository is unavailable")
	}
	return true, repo.DeliverSoloRebuildApply(work, identity, s.solo.binding, p.Request.Selector, p.Request.CommandID, args, owner, s.admitFinal, func(lease context.Context, value domain.SoloRebuildApplyReceipt) error {
		if !soloRebuildApplyBound(value) || value.CommandID != p.Request.CommandID || value.PreviewID != args.PreviewID {
			return domain.Fail("backpressure", "Solo rebuild apply exceeds bounded publication")
		}
		return soloRebuildPublish(work, lease, value.ExpiresAt, value, publication, sink)
	})
}

func (*ClientService) deliverSoloRebuild(_ context.Context, _ string, p ParsedSoloOperation, _ func(context.Context) error, _ func(context.Context, []byte) error) (bool, error) {
	if p.Request.Operation == "rebuild.preview" || p.Request.Operation == "rebuild.apply" {
		return true, domain.Fail("policy_rejected", "Solo rebuild operations require the authenticated local owner")
	}
	return false, nil
}

func soloRebuildPublish(work, lease context.Context, expires int64, value any, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	if lease == nil {
		return domain.Fail("policy_rejected", "Solo rebuild lease deadline is missing")
	}
	deadline, ok := lease.Deadline()
	if !ok || expires <= 0 {
		return domain.Fail("policy_rejected", "Solo rebuild lease deadline is missing")
	}
	if expiry := time.UnixMicro(expires); expiry.Before(deadline) {
		deadline = expiry
	}
	publish, stop := context.WithDeadline(work, deadline)
	defer stop()
	deadline, _ = publish.Deadline()
	fence := func(call context.Context) error {
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		if err := erasureContext(lease); err != nil {
			return err
		}
		if err := erasureContext(work); err != nil {
			return err
		}
		return current(call)
	}
	return soloPublish(publish, value, fence, sink)
}

func soloRebuildFTS(v []string) bool { return len(v) == 1 && v[0] == "fts" }

func soloRebuildVersion(version, kind string, subsystems []string) bool {
	if !domain.SoloRebuildSubsystems(subsystems) {
		return false
	}
	if soloRebuildFTS(subsystems) {
		return version == "solo-fts-repair-"+kind+"/v1"
	}
	return version == "solo-derived-repair-"+kind+"/v1"
}

func soloRebuildWitness(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func soloRebuildPreviewBound(v domain.SoloRebuildPreviewReceipt) bool {
	return soloRebuildVersion(v.Version, "preview", v.Subsystems) && domain.ValidateSoloID(v.CommandID) == nil && domain.ValidateSoloID(v.PreviewID) == nil && domain.ValidateSoloID(v.JobID) == nil && soloRebuildWitness(v.WitnessDigest) && v.ExpiresAt > 0
}

func soloRebuildApplyBound(v domain.SoloRebuildApplyReceipt) bool {
	return soloRebuildVersion(v.Version, "apply", v.Subsystems) && domain.ValidateSoloID(v.CommandID) == nil && domain.ValidateSoloID(v.PreviewID) == nil && domain.ValidateSoloID(v.Generation) == nil && soloRebuildWitness(v.WitnessDigest) && v.ExpiresAt > 0
}
