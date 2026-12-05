package api

import (
	"context"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Solo owner wiring of AcceptEvidenceAssessment (TASK-103, SOLO-02) as the
// correct kind evidence_assessment. The note is addressed by its assertion_id
// and resolved to the Evidence of its current version, as the ID form of kind
// assertion is; the envelope command_id is the assessment's command identity
// and gives exact replay. The attestation states how the evidence was
// acquired and what it is independent of, not that it is true. It is
// recorded only in evidence_assessments and its basis table, never in
// solo_commands, and is not enrolled in a Solo session.

type soloAssertionEvidenceRepository interface {
	ResolveSoloAssertionEvidence(context.Context, []string) ([]string, error)
	DeliverSoloAssertionEvidence(context.Context, string, *scopepolicy.Selector, string, func(domain.SoloAssertionEvidence) error) error
}

// deliverSoloAssertionEvidence is the owner's explain of a note at its current
// version (target kind assertion, no revision): Evidence identity, claimed
// kind, reported valid time and derived acquisition, published under the
// repository's read fence.
func (s *AuthorizedService) deliverSoloAssertionEvidence(ctx context.Context, selector scopepolicy.Selector, id string, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	if err := s.soloOwnerOnly(ctx); err != nil {
		return err
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, ok := s.repo.(soloAssertionEvidenceRepository)
	if !ok {
		return domain.Fail("not_available", "assertion explanation is unavailable for this repository")
	}
	return repo.DeliverSoloAssertionEvidence(ctx, principal, &selector, id, func(view domain.SoloAssertionEvidence) error {
		return soloPublish(ctx, view, current, sink)
	})
}

// parseSoloEvidenceAssessment validates exactly the evidence_assessment
// variant and returns it with a sorted basis.
func parseSoloEvidenceAssessment(a domain.SoloCorrectArguments) (domain.SoloCorrectArguments, error) {
	invalid := domain.Invalid("invalid Solo operation arguments")
	e := a.EvidenceAssessment
	if a.Kind != domain.SoloKindEvidenceAssessment || e == nil || a.Value != nil || a.Assertion != nil || a.Supersession != nil ||
		a.Knowledge != nil || a.KnowledgeAccept != nil || a.Contradiction != nil || a.Selection != nil || a.SourceLifecycle != nil || a.Temporal != nil {
		return a, invalid
	}
	if domain.ValidateSoloID(e.AssertionID) != nil || !slices.Contains([]string{"user_report", "agent_inference", "external_check"}, e.Kind) ||
		len(e.IndependentOf) > domain.MaxEvidenceAssessmentBasis || (e.Kind == "external_check") != (len(e.IndependentOf) > 0) {
		return a, invalid
	}
	basis := slices.Clone(e.IndependentOf)
	slices.Sort(basis)
	for i, id := range basis {
		if domain.ValidateSoloID(id) != nil || id == e.AssertionID || i > 0 && id == basis[i-1] {
			return a, invalid
		}
	}
	a.EvidenceAssessment = &domain.SoloEvidenceAssessment{AssertionID: e.AssertionID, Kind: e.Kind, IndependentOf: basis}
	return a, nil
}

func soloEvidenceAssessmentArguments(parsed ParsedSoloOperation) (domain.SoloCorrectArguments, bool) {
	args, ok := parsed.Arguments.(domain.SoloCorrectArguments)
	return args, ok && args.Kind == domain.SoloKindEvidenceAssessment && args.EvidenceAssessment != nil
}

func (s *AuthorizedService) deliverSoloEvidenceAssessment(ctx context.Context, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if explain, ok := parsed.Arguments.(domain.SoloExplainArguments); ok && explain.Target.Kind == "assertion" && explain.Revision == 0 {
		return true, s.deliverSoloAssertionEvidence(ctx, parsed.Request.Selector, explain.Target.ID, current, sink)
	}
	args, ok := soloEvidenceAssessmentArguments(parsed)
	if !ok {
		return false, nil
	}
	if err := s.soloOwnerOnly(ctx); err != nil {
		return true, err
	}
	repo, ok := s.repo.(soloAssertionEvidenceRepository)
	if !ok {
		return true, domain.Fail("not_available", "evidence assessment is unavailable for this repository")
	}
	r, e := parsed.Request, args.EvidenceAssessment
	evidence, err := repo.ResolveSoloAssertionEvidence(ctx, append([]string{e.AssertionID}, e.IndependentOf...))
	if err != nil {
		return true, err
	}
	request := domain.EvidenceAssessment{Version: domain.EvidenceAssessmentVersion, CommandID: r.CommandID, EvidenceID: evidence[0], EvidenceVersion: 1, Kind: e.Kind, IndependentOf: []domain.EvidenceRootReference{}}
	for _, id := range evidence[1:] {
		request.IndependentOf = append(request.IndependentOf, domain.EvidenceRootReference{EvidenceID: id, EvidenceVersion: 1})
	}
	selector := r.Selector
	accepted, err := s.AcceptEvidenceAssessment(ctx, &selector, request)
	if err != nil {
		return true, err
	}
	return true, soloPublish(ctx, domain.SoloEvidenceAssessmentReceipt{CommandID: r.CommandID, Kind: args.Kind, State: "complete", Enrollment: "not_enrolled",
		AssertionID: e.AssertionID, EvidenceID: accepted.EvidenceID, Assessment: accepted.Kind, Independent: len(accepted.IndependentOf), AcceptedBy: "owner",
		RecordedAt: accepted.RecordedAt.UTC().Format(time.RFC3339Nano)}, current, sink)
}

// A client operations grant has no owner authority: the attestation is
// refused by name, never routed to a client writer.
func (s *ClientService) deliverSoloEvidenceAssessment(parsed ParsedSoloOperation) (bool, error) {
	if _, ok := soloEvidenceAssessmentArguments(parsed); !ok {
		return false, nil
	}
	return true, domain.Fail("policy_rejected", "this Solo operation requires trusted owner authority")
}
