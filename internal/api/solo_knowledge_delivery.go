package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Solo owner wiring of the accepted Knowledge, contradiction and selection
// calls (SOLO-04/05/06). Each ledger kind of correct calls exactly one existing
// AuthorizedService method, so its admission, authority and storage are those
// of the Go API; the envelope command_id is the canonical ledger command
// identity and gives exact replay. None is enrolled in a Solo session.

type soloKnowledgeReviewRepository interface {
	DeliverKnowledgeReview(context.Context, string, *scopepolicy.Selector, domain.KnowledgeQuery, func(context.Context, domain.KnowledgeReview) error) error
	DeliverKnowledgeExplanation(context.Context, string, *scopepolicy.Selector, domain.KnowledgeQuery, func(context.Context, domain.KnowledgeView, []domain.EvidenceArtifactReference) error) error
}

// parseSoloLedgerCorrect validates exactly one ledger variant for its kind and
// returns the canonical (normalized) arguments. The envelope command identity
// is bound later; a placeholder only exercises the shared normalizers.
func parseSoloLedgerCorrect(a domain.SoloCorrectArguments) (domain.SoloCorrectArguments, error) {
	invalid := domain.Invalid("invalid Solo operation arguments")
	const placeholder = "00000000-0000-4000-8000-000000000000"
	set := 0
	for _, present := range []bool{a.Value != nil, a.Assertion != nil, a.Supersession != nil, a.Knowledge != nil, a.KnowledgeAccept != nil, a.Contradiction != nil, a.Selection != nil, a.SourceLifecycle != nil, a.EvidenceAssessment != nil, a.Temporal != nil} {
		if present {
			set++
		}
	}
	if set != 1 {
		return a, invalid
	}
	switch a.Kind {
	case domain.SoloKindKnowledge:
		k := a.Knowledge
		if k == nil || domain.ValidateSoloID(k.KnowledgeID) != nil {
			return a, invalid
		}
		r, err := domain.NormalizeKnowledgeDerive(domain.KnowledgeDerive{Version: domain.KnowledgeVersion, KnowledgeID: k.KnowledgeID, CommandID: placeholder, ExpectedRevision: k.ExpectedRevision, Memberships: k.Memberships, Body: k.Body, AcknowledgedDowngrades: k.AcknowledgedDowngrades})
		if err != nil {
			return a, err
		}
		a.Knowledge = &domain.SoloKnowledgeDerive{KnowledgeID: r.KnowledgeID, ExpectedRevision: r.ExpectedRevision, Memberships: r.Memberships, Body: r.Body, AcknowledgedDowngrades: r.AcknowledgedDowngrades}
	case domain.SoloKindKnowledgeAccept:
		k := a.KnowledgeAccept
		if k == nil || domain.ValidateSoloID(k.KnowledgeID) != nil {
			return a, invalid
		}
		if _, err := domain.NormalizeKnowledgeAccept(domain.KnowledgeAccept{Version: domain.KnowledgeVersion, KnowledgeID: k.KnowledgeID, CommandID: placeholder, ExpectedRevision: k.ExpectedRevision}); err != nil {
			return a, err
		}
	case domain.SoloKindContradiction:
		c := a.Contradiction
		if c == nil || domain.ValidateSoloID(c.CommandID) != nil || domain.ValidateSoloID(c.LeftID) != nil || domain.ValidateSoloID(c.RightID) != nil {
			return a, invalid
		}
		v, err := domain.NormalizeContradiction(*c)
		if err != nil {
			return a, err
		}
		a.Contradiction = &v
	case domain.SoloKindSelection:
		v := a.Selection
		if v == nil || domain.ValidateSoloID(v.OutputID) != nil || domain.ValidateSoloID(v.KnowledgeID) != nil {
			return a, invalid
		}
		if _, err := domain.NormalizeKnowledgeSelection(domain.KnowledgeSelection{Version: domain.KnowledgeSelectionVersion, OutputID: v.OutputID, CommandID: placeholder, KnowledgeID: v.KnowledgeID, Revision: v.Revision, ConsumerClaim: v.ConsumerClaim}); err != nil {
			return a, err
		}
	case domain.SoloKindSourceLifecycle:
		if a.SourceLifecycle == nil {
			return a, invalid
		}
		if _, err := a.SourceLifecycle.Request(placeholder); err != nil {
			return a, err
		}
	default:
		return a, invalid
	}
	return a, nil
}

// soloOwnerOnly requires trusted owner authentication; operation data never
// supplies it.
func (s *AuthorizedService) soloOwnerOnly(ctx context.Context) error {
	owner, err := s.auth.Owner(ctx)
	if current := ctx.Err(); current != nil {
		return current
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if err != nil || !owner {
		return domain.Fail("policy_rejected", "authenticated owner authority is required")
	}
	return nil
}

// soloOwnerSurface reports the operations this file owns.
func soloOwnerSurface(parsed ParsedSoloOperation) bool {
	switch args := parsed.Arguments.(type) {
	case domain.SoloCorrectArguments:
		return domain.SoloLedgerKind(args.Kind)
	case domain.SoloExplainArguments:
		return args.Target.Kind == "knowledge"
	case domain.SoloReviewArguments:
		return true
	}
	return false
}

func (s *AuthorizedService) deliverSoloKnowledge(ctx context.Context, principal string, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if !soloOwnerSurface(parsed) {
		return false, nil
	}
	if err := s.soloOwnerOnly(ctx); err != nil {
		return true, err
	}
	r := parsed.Request
	selector := r.Selector
	switch args := parsed.Arguments.(type) {
	case domain.SoloReviewArguments:
		return true, s.deliverSoloReview(ctx, principal, selector, args, current, sink)
	case domain.SoloExplainArguments:
		return true, s.deliverSoloKnowledgeExplanation(ctx, principal, selector, args, current, sink)
	case domain.SoloCorrectArguments:
		repo, ok := s.repo.(soloKnowledgeReviewRepository)
		if !ok {
			return true, domain.Fail("not_available", "Solo Knowledge operations are unavailable for this repository")
		}
		receipt := domain.SoloLedgerReceipt{CommandID: r.CommandID, Kind: args.Kind, State: "complete", Enrollment: "not_enrolled"}
		switch args.Kind {
		case domain.SoloKindKnowledge:
			k := args.Knowledge
			derived, err := s.DeriveKnowledge(ctx, &selector, domain.KnowledgeDerive{Version: domain.KnowledgeVersion, KnowledgeID: k.KnowledgeID, CommandID: r.CommandID, ExpectedRevision: k.ExpectedRevision, Memberships: k.Memberships, Body: k.Body, AcknowledgedDowngrades: k.AcknowledgedDowngrades})
			if err != nil {
				return true, err
			}
			// The report carries source features, so it is published under the
			// review read's own authority fence, never after it.
			return true, repo.DeliverKnowledgeReview(ctx, principal, &selector, domain.KnowledgeQuery{Version: domain.KnowledgeVersion, KnowledgeID: derived.KnowledgeID, Revision: derived.Revision}, func(work context.Context, review domain.KnowledgeReview) error {
				receipt.Knowledge = &domain.SoloKnowledgeReceipt{KnowledgeID: review.KnowledgeID, Revision: review.Revision, Status: review.Status, RecordedAt: review.RecordedAt, RoleDowngrades: review.RoleDowngrades, ProtectedChanges: review.ProtectedChanges, Review: review.Review}
				return soloPublish(work, receipt, current, sink)
			})
		case domain.SoloKindKnowledgeAccept:
			k := args.KnowledgeAccept
			// The proposal's report is a function of its immutable body and
			// exact source versions, and acceptance binds that same revision.
			var classes []string
			if err := repo.DeliverKnowledgeReview(ctx, principal, &selector, domain.KnowledgeQuery{Version: domain.KnowledgeVersion, KnowledgeID: k.KnowledgeID, Revision: k.ExpectedRevision}, func(_ context.Context, review domain.KnowledgeReview) error {
				classes = domain.ProtectedClasses(review.ProtectedChanges)
				return nil
			}); err != nil {
				return true, err
			}
			if len(classes) > 0 && !k.AcknowledgeProtectedChanges {
				return true, domain.Fail("conflict", "accepting this Knowledge proposal requires acknowledge_protected_changes; flagged classes: "+strings.Join(classes, ","))
			}
			accepted, err := s.AcceptKnowledge(ctx, &selector, domain.KnowledgeAccept{Version: domain.KnowledgeVersion, KnowledgeID: k.KnowledgeID, CommandID: r.CommandID, ExpectedRevision: k.ExpectedRevision, AcknowledgeProtectedChanges: k.AcknowledgeProtectedChanges})
			if err != nil {
				return true, err
			}
			receipt.Knowledge = &domain.SoloKnowledgeReceipt{KnowledgeID: accepted.KnowledgeID, Revision: accepted.Revision, Status: accepted.Status, RecordedAt: accepted.RecordedAt}
			if k.AcknowledgeProtectedChanges {
				receipt.Knowledge.AcknowledgedProtected = classes
			}
		case domain.SoloKindContradiction:
			c, err := s.Contradict(ctx, &selector, *args.Contradiction)
			if err != nil {
				return true, err
			}
			receipt.Contradiction = &c
		case domain.SoloKindSelection:
			v := args.Selection
			selected, err := s.RecordKnowledgeSelection(ctx, &selector, domain.KnowledgeSelection{Version: domain.KnowledgeSelectionVersion, OutputID: v.OutputID, CommandID: r.CommandID, KnowledgeID: v.KnowledgeID, Revision: v.Revision, ConsumerClaim: v.ConsumerClaim})
			if err != nil {
				return true, err
			}
			receipt.Selection = &selected
		case domain.SoloKindSourceLifecycle:
			lifecycle, err := s.applySoloSourceLifecycle(ctx, selector, r.CommandID, *args.SourceLifecycle)
			if err != nil {
				return true, err
			}
			receipt.SourceLifecycle = &lifecycle
		}
		// Identity/status receipts only, as the Go API returns them.
		return true, soloPublish(ctx, receipt, current, sink)
	}
	return false, nil
}

// soloAbsent reports a support read that is legitimately absent (stale, not
// the head, or not readable), as opposed to a cancellation or policy change.
func soloAbsent(err error) bool {
	var e *domain.Error
	return errors.As(err, &e) && (e.Code == "not_found" || e.Code == "not_available")
}

func (s *AuthorizedService) deliverSoloKnowledgeExplanation(ctx context.Context, principal string, selector scopepolicy.Selector, args domain.SoloExplainArguments, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	repo, ok := s.repo.(soloKnowledgeReviewRepository)
	if !ok {
		return domain.Fail("not_available", "Solo Knowledge explanation is unavailable for this repository")
	}
	if args.Revision > domain.MaxKnowledgeRevisions {
		return domain.Invalid("invalid Knowledge revision")
	}
	query := domain.KnowledgeQuery{Version: domain.KnowledgeVersion, KnowledgeID: args.Target.ID, Revision: int(args.Revision)}
	// Evidence support describes only the current head with current sources.
	var support *domain.KnowledgeEvidenceSupportResult
	if args.Revision == 0 {
		head := 0
		if err := repo.DeliverKnowledgeReview(ctx, principal, &selector, query, func(_ context.Context, review domain.KnowledgeReview) error {
			head = review.Revision
			return nil
		}); err != nil {
			return err
		}
		result, err := s.DescribeKnowledgeEvidenceSupport(ctx, &selector, domain.KnowledgeEvidenceSupportQuery{Version: 1, KnowledgeID: args.Target.ID, ExpectedRevision: head})
		switch {
		case err == nil:
			support = &result
		case !soloAbsent(err):
			return err
		}
	}
	return repo.DeliverKnowledgeExplanation(ctx, principal, &selector, query, func(work context.Context, view domain.KnowledgeView, artifacts []domain.EvidenceArtifactReference) error {
		out := domain.SoloKnowledgeExplanation{Knowledge: view, Artifacts: artifacts}
		if support != nil && view.Freshness == "current" && support.Revision == view.Revision {
			out.EvidenceSupport = support
		}
		return soloPublish(work, out, current, sink)
	})
}

// A client operations grant has no owner authority: the owner surface is
// refused by name, never routed to a client writer.
func (s *ClientService) deliverSoloKnowledge(_ context.Context, _ string, parsed ParsedSoloOperation, _ func(context.Context) error, _ func(context.Context, []byte) error) (bool, error) {
	if !soloOwnerSurface(parsed) {
		return false, nil
	}
	return true, domain.Fail("policy_rejected", "this Solo operation requires trusted owner authority")
}
