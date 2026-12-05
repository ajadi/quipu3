package api

import (
	"context"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Trusted Store composition owns the private artifact directory; the request
// selects no path. Snapshot is owner-only and records its receipt before the
// synchronous sink runs, so a retry with the same command_id replays it.
type soloSnapshotRepository interface {
	DeliverSoloSnapshot(context.Context, string, string, scopepolicy.Selector, string, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloSnapshotReceipt) error) error
	MintSoloSnapshot(context.Context, string, string, scopepolicy.Selector, string, func(context.Context, string) error, scopepolicy.Admission) (domain.SoloSnapshotFacts, error)
}

type soloCommandStatusRepository interface {
	DeliverSoloCommandStatus(context.Context, string, string, scopepolicy.Selector, domain.SoloStatusArguments, func(context.Context, string) error, func(context.Context, domain.SoloCommandStatusPage) error) error
}

func soloSnapshotFactsBound(f domain.SoloSnapshotFacts) bool {
	if !soloText(f.CoreID, 128) || !soloText(f.LedgerSHA256, 64) || !soloText(f.SHA256, 64) || f.Bytes <= 0 || f.Bytes > 1<<30 || f.SchemaVersion <= 0 ||
		len(f.Projects) > domain.SoloSnapshotMaxProjects || len(f.Embeddings) > domain.SoloSnapshotMaxGenerations || len(f.NotRecorded) > 16 || !soloText(f.ReceiptHeads.RestoreAuditDisposition, 16) {
		return false
	}
	for _, p := range f.Projects {
		if !soloText(p, 128) {
			return false
		}
	}
	for _, n := range f.NotRecorded {
		if n == "" || !soloText(n, 64) {
			return false
		}
	}
	for _, g := range f.Embeddings {
		if g.Identity.Validate() != nil || !soloText(g.Status, 16) {
			return false
		}
	}
	return true
}

func soloSnapshotReceiptBound(v domain.SoloSnapshotReceipt, command string) bool {
	if v.Version != domain.SoloSnapshotReceiptVersion || v.CommandID != command || domain.ValidateSoloID(v.ArtifactID) != nil || v.ContentProof != domain.SoloSnapshotContentProofNotRun || v.CreatedAt <= 0 || len(v.Checked) > 16 {
		return false
	}
	for _, c := range v.Checked {
		if c == "" || !soloText(c, 64) {
			return false
		}
	}
	if len(v.RetentionRemoved) > 64 {
		return false
	}
	for _, id := range v.RetentionRemoved {
		if domain.ValidateSoloID(id) != nil || id == v.ArtifactID {
			return false
		}
	}
	return soloSnapshotFactsBound(v.Snapshot)
}

func soloCommandStatusBound(v domain.SoloCommandStatusPage, args domain.SoloStatusArguments) bool {
	if v.Version != domain.SoloCommandStatusVersion || v.CommandID != args.TargetCommandID || !soloText(v.Operation, 64) || v.Operation == "" || len(v.Steps) > args.Limit || !soloText(v.NextCursor, 2048) || !soloText(v.Progress.State, 32) {
		return false
	}
	for _, s := range v.Steps {
		if s.Step <= 0 || !soloText(s.State, 32) || !soloText(s.StepDigest, 64) || !soloText(s.ResultDigest, 64) {
			return false
		}
	}
	return true
}

func (s *AuthorizedService) deliverSoloSnapshot(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	switch p.Request.Operation {
	case "snapshot", "command.status":
	default:
		return false, nil
	}
	if s == nil || s.solo == nil || current == nil || sink == nil {
		return true, domain.Fail("not_available", "Solo snapshot delivery is unavailable")
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	owner := func(call context.Context, expected string) error {
		if expected != identity {
			return domain.Fail("policy_rejected", "Solo owner identity changed")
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
	r := p.Request
	if r.Operation == "command.status" {
		args, ok := p.Arguments.(domain.SoloStatusArguments)
		if !ok || r.CommandID != "" || domain.ValidateSoloID(args.TargetCommandID) != nil {
			return true, domain.Invalid("an exact read-only command status request is required")
		}
		repo, ok := s.repo.(soloCommandStatusRepository)
		if !ok {
			return true, domain.Fail("not_available", "Solo command status repository is unavailable")
		}
		return true, repo.DeliverSoloCommandStatus(work, identity, s.solo.binding, r.Selector, args, owner, func(call context.Context, page domain.SoloCommandStatusPage) error {
			if !soloCommandStatusBound(page, args) {
				return domain.Fail("backpressure", "Solo command status exceeds bounded publication")
			}
			return soloPublish(call, page, publication, sink)
		})
	}
	if domain.ValidateSoloID(r.CommandID) != nil {
		return true, domain.Invalid("an immutable Solo command UUID is required")
	}
	repo, ok := s.repo.(soloSnapshotRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo snapshot repository is unavailable")
	}
	return true, repo.DeliverSoloSnapshot(work, identity, s.solo.binding, r.Selector, r.CommandID, owner, s.admitFinal, func(call context.Context, receipt domain.SoloSnapshotReceipt) error {
		if !soloSnapshotReceiptBound(receipt, r.CommandID) {
			return domain.Fail("backpressure", "Solo snapshot receipt exceeds bounded publication")
		}
		return soloPublish(call, receipt, publication, sink)
	})
}

// A client credential never mints a store copy (the solo_commands trigger
// refuses a client snapshot as well). Status of client-owned commands needs an
// operations grant, which the Solo package does not issue.
func (*ClientService) deliverSoloSnapshot(_ context.Context, _ string, p ParsedSoloOperation, _ func(context.Context) error, _ func(context.Context, []byte) error) (bool, error) {
	switch p.Request.Operation {
	case "snapshot":
		return true, domain.Fail("policy_rejected", "Solo snapshot requires the authenticated local owner")
	case "command.status":
		return true, domain.Fail("policy_rejected", "Solo command status requires the authenticated local owner")
	}
	return false, nil
}

// MintSoloSnapshotFile copies the owned store to destination, a new path the
// trusted local composition chose in a directory private to the owner, for
// the authenticated local owner of project. It is the snapshot primitive the
// local command line and the shared host's private owner channel use; no
// request or remote route can select it.
func (s *AuthorizedService) MintSoloSnapshotFile(ctx context.Context, project, destination string) (domain.SoloSnapshotFacts, error) {
	var zero domain.SoloSnapshotFacts
	if s == nil || !filepath.IsAbs(destination) {
		return zero, domain.Invalid("an absolute snapshot destination is required")
	}
	identity, err := s.erasureOwner(ctx, ctx, "")
	if err != nil {
		return zero, err
	}
	repo, ok := s.repo.(soloSnapshotRepository)
	if !ok {
		return zero, domain.Fail("not_available", "Solo snapshot repository is unavailable")
	}
	selector := scopepolicy.Selector{CurrentProject: project, Consumer: "snapshot"}
	owner := func(call context.Context, expected string) error {
		if expected != identity {
			return domain.Fail("policy_rejected", "Solo owner identity changed")
		}
		_, err := s.erasureOwner(call, ctx, identity)
		return err
	}
	return repo.MintSoloSnapshot(ctx, identity, "snapshot:local-owner", selector, destination, owner, s.admitFinal)
}
