package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Trusted Store composition owns artifact directories and worker configuration.
// Each method keeps its current source authority through the synchronous sink;
// start/step commit their immutable command outcome before invoking that sink.
// Report must revalidate the full source closure, not just the requested page.
type soloIntegrityRepository interface {
	DeliverSoloIntegrityStart(context.Context, string, string, scopepolicy.Selector, string, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloIntegrityStartReceipt) error) error
	DeliverSoloIntegrityStep(context.Context, string, string, scopepolicy.Selector, string, domain.SoloJobArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloIntegrityStepReceipt) error) error
	DeliverSoloIntegrityReport(context.Context, string, string, scopepolicy.Selector, domain.SoloReportArguments, func(context.Context, string) error, func(context.Context, domain.SoloIntegrityReportPage) error) error
}

func soloIntegrityOperation(operation string) bool {
	switch operation {
	case "integrity.start", "integrity.step", "integrity.report":
		return true
	}
	return false
}

func soloIntegrityStrings(values []string) bool {
	if len(values) > 64 {
		return false
	}
	for _, value := range values {
		if value == "" || !soloText(value, 128) {
			return false
		}
	}
	return true
}

// soloIntegrityFamilies bounds the table names of an owner-wide receipt: the
// canonical schema has fewer than 256 tables.
func soloIntegrityFamilies(values []string) bool {
	if len(values) > 256 {
		return false
	}
	for _, value := range values {
		if value == "" || !soloText(value, 128) {
			return false
		}
	}
	return true
}

func soloIntegrityFindings(values []domain.SoloIntegrityFinding) bool {
	if len(values) > 64 {
		return false
	}
	for _, value := range values {
		if value.Code == "" || !soloText(value.Code, 128) || value.Row < 0 {
			return false
		}
	}
	return true
}

func soloIntegrityWitnessBound(w domain.SoloIntegrityWitness) bool {
	return soloText(w.ArtifactID, 64) && soloText(w.WitnessDigest, 64) && soloText(w.SHA256, 64) && soloText(w.CoreID, 128) && w.Bytes > 0 && w.Bytes <= 1<<30 && w.SchemaVersion > 0
}

func soloIntegrityCursorBound(c domain.SoloIntegrityScanCursor) bool {
	return soloText(c.Phase, 64) && c.After >= 0 && c.Generation >= 0
}

// Bound lists and strings before JSON allocation. The final encoded envelope
// still passes soloPublish's 64KiB limit; these bounds grant no proof authority.
func soloIntegrityReceiptBound(value any) bool {
	switch v := value.(type) {
	case domain.SoloIntegrityStartReceipt:
		return soloText(v.Version, 64) && soloText(v.JobID, 64) && soloText(v.CommandID, 64) && soloText(v.State, 64) && soloIntegrityWitnessBound(v.Witness) && soloIntegrityStrings(v.Completed) && soloIntegrityStrings(v.Pending) && soloIntegrityFamilies(v.Unproven)
	case domain.SoloIntegrityStepReceipt:
		return soloText(v.Version, 64) && soloText(v.JobID, 64) && soloText(v.CommandID, 64) && soloText(v.WitnessDigest, 64) && soloText(v.State, 64) && v.Step > 0 && v.CheckedRows >= 0 && v.CheckedRows <= 64 && v.PeakBytes > 0 && v.PeakBytes <= 128<<20 && soloIntegrityCursorBound(v.Before) && (v.Next == nil || soloIntegrityCursorBound(*v.Next)) && soloIntegrityStrings(v.Completed) && soloIntegrityStrings(v.Pending) && soloIntegrityFindings(v.Findings)
	case domain.SoloIntegrityReportPage:
		return soloText(v.Version, 64) && soloText(v.JobID, 64) && soloText(v.State, 64) && soloIntegrityWitnessBound(v.Witness) && soloIntegrityStrings(v.Completed) && soloIntegrityStrings(v.Pending) && soloIntegrityFindings(v.Findings) && soloText(v.NextCursor, 2048) && soloIntegrityFamilies(v.Unproven)
	}
	return false
}

func soloIntegritySink[T any](ctx context.Context, current func(context.Context) error, bound func(T) bool, sink func(context.Context, []byte) error) func(context.Context, T) error {
	return func(work context.Context, value T) error {
		if work == nil {
			return domain.Fail("policy_rejected", "Solo integrity lease deadline is missing")
		}
		deadline, ok := work.Deadline()
		if !ok {
			return domain.Fail("policy_rejected", "Solo integrity lease deadline is missing")
		}
		// Retain caller cancellation even if a repository supplies a detached
		// context. Its earlier authority expiry remains an additional bound.
		publish, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if err := erasureContext(work); err != nil {
			return err
		}
		if err := current(publish); err != nil {
			return err
		}
		if !bound(value) || !soloIntegrityReceiptBound(value) {
			return domain.Fail("backpressure", "Solo integrity receipt exceeds bounded publication")
		}
		return soloPublish(publish, value, current, sink)
	}
}

func (s *AuthorizedService) deliverSoloIntegrity(ctx context.Context, identity string, p ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if !soloIntegrityOperation(p.Request.Operation) {
		return false, nil
	}
	if sink == nil || s == nil || s.solo == nil || current == nil {
		return true, domain.Fail("not_available", "Solo integrity delivery is unavailable")
	}
	// integrity.start/step/report have no internal request budget: only the
	// caller's own cancellation or deadline bounds them (TASK-144 adaptive).
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	owner := func(call context.Context, expected string) error {
		if expected != identity {
			return domain.Fail("policy_rejected", "Solo integrity owner identity changed")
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
	repo, ok := s.repo.(soloIntegrityRepository)
	if !ok {
		return true, domain.Fail("not_available", "Solo integrity repository is unavailable")
	}
	r := p.Request
	switch r.Operation {
	case "integrity.start":
		if domain.ValidateSoloID(r.CommandID) != nil {
			return true, domain.Invalid("an immutable Solo command UUID is required")
		}
		return true, repo.DeliverSoloIntegrityStart(work, identity, s.solo.binding, r.Selector, r.CommandID, owner, s.admitFinal, soloIntegritySink(work, publication, func(v domain.SoloIntegrityStartReceipt) bool {
			return v.CommandID == r.CommandID && domain.ValidateSoloID(v.JobID) == nil
		}, sink))
	case "integrity.step":
		args, ok := p.Arguments.(domain.SoloJobArguments)
		if !ok || domain.ValidateSoloID(r.CommandID) != nil || domain.ValidateSoloID(args.JobID) != nil {
			return true, domain.Invalid("exact integrity job and command UUIDs are required")
		}
		return true, repo.DeliverSoloIntegrityStep(work, identity, s.solo.binding, r.Selector, r.CommandID, args, owner, s.admitFinal, soloIntegritySink(work, publication, func(v domain.SoloIntegrityStepReceipt) bool {
			return v.CommandID == r.CommandID && v.JobID == args.JobID
		}, sink))
	case "integrity.report":
		args, ok := p.Arguments.(domain.SoloReportArguments)
		if !ok || r.CommandID != "" || domain.ValidateSoloID(args.JobID) != nil {
			return true, domain.Invalid("an exact read-only integrity report is required")
		}
		return true, repo.DeliverSoloIntegrityReport(work, identity, s.solo.binding, r.Selector, args, owner, soloIntegritySink(work, publication, func(v domain.SoloIntegrityReportPage) bool {
			return v.JobID == args.JobID && len(v.Findings) <= args.Limit
		}, sink))
	}
	return false, nil
}

func (*ClientService) deliverSoloIntegrity(_ context.Context, _ string, p ParsedSoloOperation, _ func(context.Context) error, _ func(context.Context, []byte) error) (bool, error) {
	if !soloIntegrityOperation(p.Request.Operation) {
		return false, nil
	}
	return true, domain.Fail("policy_rejected", "Solo integrity operations require the authenticated local owner")
}
