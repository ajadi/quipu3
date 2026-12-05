package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Trusted composition resolves the artifact ID and authenticates its complete
// source closure. The repository commits the immutable preview outcome before
// publication and retains current authority through the synchronous sink.
// This interface does not advertise apply or disposition without their engine.
type soloRestorePreviewRepository interface {
	DeliverSoloRestorePreview(context.Context, string, string, scopepolicy.Selector, string, domain.SoloRestorePreviewArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloRestorePreviewReceipt) error) error
}

func soloRestorePreviewBound(v domain.SoloRestorePreviewReceipt) bool {
	if v.Version != "solo-restore-preview/v1" || domain.ValidateSoloID(v.CommandID) != nil || domain.ValidateSoloID(v.PreviewID) != nil || domain.ValidateSoloID(v.ArtifactID) != nil || v.CoreID == "" || !soloText(v.CoreID, 128) || v.SchemaVersion <= 0 || v.ReceiptCutoff < 0 || len(v.Uncertainty) > 64 {
		return false
	}
	for _, code := range v.Uncertainty {
		if code == "" || !soloText(code, 128) {
			return false
		}
	}
	return soloRestoreAdditionsBound(v.ArtifactSource, v.Snapshot, v.Validation)
}

// soloRestoreAdditionsBound bounds the optional fields restore added after
// its first receipt shape; each is absent from an earlier receipt.
func soloRestoreAdditionsBound(source string, facts *domain.SoloSnapshotFacts, validation *domain.SoloRestoreValidation) bool {
	if !soloText(source, 32) || facts != nil && !soloSnapshotFactsBound(*facts) {
		return false
	}
	if validation == nil {
		return true
	}
	if len(validation.FTS) > 8 || len(validation.Embeddings) > domain.SoloSnapshotMaxGenerations || !soloText(validation.Model, 32) {
		return false
	}
	for _, c := range validation.FTS {
		if !soloText(c.Table, 64) || !soloText(c.Result, 32) {
			return false
		}
	}
	for _, c := range validation.Embeddings {
		if !soloText(c.Result, 32) || !soloText(c.Model, 32) {
			return false
		}
	}
	return true
}

func (s *AuthorizedService) deliverSoloRestore(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if p.Request.Operation == "restore.disposition" {
		return true, s.deliverSoloRestoreDisposition(ctx, identity, p, current, sink)
	}
	if p.Request.Operation == "restore.apply" {
		return true, s.deliverSoloRestoreApply(ctx, identity, p, current, sink)
	}
	if p.Request.Operation != "restore.preview" {
		return false, nil
	}
	if s == nil || s.solo == nil || current == nil || sink == nil {
		return true, domain.Fail("not_available", "Solo restore preview delivery is unavailable")
	}
	work, cancel := context.WithTimeoutCause(ctx, domain.SoloRequestBudget, domain.ErrSoloRequestBudget)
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
		return true, err
	}
	args, ok := p.Arguments.(domain.SoloRestorePreviewArguments)
	if !ok || domain.ValidateSoloID(p.Request.CommandID) != nil || domain.ValidateSoloID(args.ArtifactID) != nil {
		return true, domain.Invalid("exact restore artifact and command UUIDs are required")
	}
	repo, ok := s.repo.(soloRestorePreviewRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo restore preview repository is unavailable")
	}
	return true, repo.DeliverSoloRestorePreview(work, identity, s.solo.binding, p.Request.Selector, p.Request.CommandID, args, owner, s.admitFinal, func(lease context.Context, value domain.SoloRestorePreviewReceipt) error {
		if lease == nil {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		deadline, ok := lease.Deadline()
		if !ok {
			return domain.Fail("policy_rejected", "Solo restore lease deadline is missing")
		}
		publish, stop := context.WithDeadline(work, deadline)
		defer stop()
		if err := erasureContext(lease); err != nil {
			return err
		}
		if err := publication(publish); err != nil {
			return err
		}
		if !soloRestorePreviewBound(value) || value.CommandID != p.Request.CommandID || value.ArtifactID != args.ArtifactID {
			return domain.Fail("backpressure", "Solo restore preview exceeds bounded publication")
		}
		return soloPublish(publish, value, publication, sink)
	})
}

func (*ClientService) deliverSoloRestore(_ context.Context, _ string, p ParsedSoloOperation, _ func(context.Context) error, _ func(context.Context, []byte) error) (bool, error) {
	switch p.Request.Operation {
	case "restore.preview", "restore.apply", "restore.disposition":
		return true, domain.Fail("policy_rejected", "Solo restore operations require the authenticated local owner")
	}
	return false, nil
}
