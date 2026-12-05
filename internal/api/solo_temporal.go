package api

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
)

// Solo owner wiring of temporal assertions (SOLO-03): correct kind temporal
// calls ReviseTemporal with the envelope command_id as the revision's command
// identity (exact replay), and explain of a temporal target with as_of calls
// DeliverTemporal, which binds both the valid and the recorded time. Both are
// owner-only, recorded only in the temporal tables (never in solo_commands)
// and never enrolled in a Solo session. A review deadline makes an answer
// stale; it never makes it false.

// parseSoloTemporalCorrect validates exactly the temporal variant with the
// shared normalizer; the envelope command identity is bound at delivery.
func parseSoloTemporalCorrect(a domain.SoloCorrectArguments) (domain.SoloCorrectArguments, error) {
	invalid := domain.Invalid("invalid Solo operation arguments")
	const placeholder = "00000000-0000-4000-8000-000000000000"
	if a.Kind != domain.SoloKindTemporal || a.Temporal == nil || a.Value != nil || a.Assertion != nil || a.Supersession != nil ||
		a.Knowledge != nil || a.KnowledgeAccept != nil || a.Contradiction != nil || a.Selection != nil || a.SourceLifecycle != nil || a.EvidenceAssessment != nil {
		return a, invalid
	}
	r, err := domain.NormalizeTemporalRevision(a.Temporal.Revision(placeholder))
	if err != nil {
		return a, err
	}
	a.Temporal = &domain.SoloTemporalRevision{TimelineID: r.TimelineID, ExpectedRevision: r.ExpectedRevision, Kind: r.Kind, Arrival: r.Arrival, TargetSegmentID: r.TargetSegmentID,
		Source: r.Source, ValidFrom: r.ValidFrom, ValidUntil: r.ValidUntil, ReviewDue: r.ReviewDue}
	return a, nil
}

// parseSoloTemporalExplain requires the timeline identity and both times.
func parseSoloTemporalExplain(a domain.SoloExplainArguments) (domain.SoloExplainArguments, error) {
	t := a.Target
	if domain.ValidateSoloID(t.ID) != nil || t.ProjectScope != "" || t.StateKind != "" || t.EntityID != "" || a.Revision != 0 || a.AsOf == nil {
		return a, domain.Invalid("invalid Solo operation arguments")
	}
	q, err := domain.NormalizeTemporalQuery(domain.TemporalQuery{TimelineID: t.ID, ValidAt: a.AsOf.ValidAt, RecordedAt: a.AsOf.RecordedAt})
	if err != nil {
		return a, err
	}
	a.AsOf = &domain.SoloTemporalAsOf{ValidAt: q.ValidAt, RecordedAt: q.RecordedAt}
	return a, nil
}

func soloTemporalSurface(parsed ParsedSoloOperation) bool {
	switch args := parsed.Arguments.(type) {
	case domain.SoloCorrectArguments:
		return args.Kind == domain.SoloKindTemporal && args.Temporal != nil
	case domain.SoloExplainArguments:
		return args.Target.Kind == domain.SoloTargetTemporal && args.AsOf != nil
	}
	return false
}

func (s *AuthorizedService) deliverSoloTemporal(ctx context.Context, parsed ParsedSoloOperation, current func(context.Context) error, sink func(context.Context, []byte) error) (bool, error) {
	if !soloTemporalSurface(parsed) {
		return false, nil
	}
	if err := s.soloOwnerOnly(ctx); err != nil {
		return true, err
	}
	r := parsed.Request
	selector := r.Selector
	switch args := parsed.Arguments.(type) {
	case domain.SoloCorrectArguments:
		receipt, err := s.ReviseTemporal(ctx, &selector, args.Temporal.Revision(r.CommandID))
		if err != nil {
			return true, err
		}
		return true, soloPublish(ctx, domain.SoloTemporalReceipt{CommandID: r.CommandID, Kind: args.Kind, State: "complete", Enrollment: "not_enrolled", Temporal: receipt}, current, sink)
	case domain.SoloExplainArguments:
		// The view is published under the temporal read's own fence.
		return true, s.DeliverTemporal(ctx, &selector, domain.TemporalQuery{TimelineID: args.Target.ID, ValidAt: args.AsOf.ValidAt, RecordedAt: args.AsOf.RecordedAt}, func(payload []byte) error {
			if len(payload) > domain.SoloOperationsMaxBytes {
				return domain.Invalid("Solo receipt exceeds bounded publication envelope")
			}
			if err := erasureContext(ctx); err != nil {
				return err
			}
			if err := current(ctx); err != nil {
				return err
			}
			return sink(ctx, payload)
		})
	}
	return false, nil
}

// A client operations grant has no owner authority.
func (s *ClientService) deliverSoloTemporal(parsed ParsedSoloOperation) (bool, error) {
	if !soloTemporalSurface(parsed) {
		return false, nil
	}
	return true, domain.Fail("policy_rejected", "this Solo operation requires trusted owner authority")
}
