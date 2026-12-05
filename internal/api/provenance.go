package api

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ProvenanceRepository keeps source delivery and Assertion mutation behind the
// same authoritative policy fence used by the Core's other protected surfaces.
type ProvenanceRepository interface {
	DeliverEvidenceOrigin(context.Context, string, *scopepolicy.Selector, string, string, func([]byte) error) error
	DeliverEvidenceAudit(context.Context, string, *scopepolicy.Selector, func([]byte) error) error
	ReviseAssertion(context.Context, string, *scopepolicy.Selector, string, string, int, string, string, scopepolicy.Admission) (int, error)
}

func (s *AuthorizedService) provenanceRepository() (ProvenanceRepository, error) {
	repo, ok := s.repo.(ProvenanceRepository)
	if !ok {
		return nil, domain.Fail("not_available", "provenance is not available for this repository")
	}
	return repo, nil
}

// DeliverEvidenceOrigin publishes one exact source event only while its current
// membership, grant and deny checks are valid. Absent and hidden origins match.
func (s *AuthorizedService) DeliverEvidenceOrigin(ctx context.Context, selector *scopepolicy.Selector, source, eventID string, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	repo, err := s.provenanceRepository()
	if err != nil {
		return err
	}
	return repo.DeliverEvidenceOrigin(ctx, principal, selector, source, eventID, sink)
}

// DeliverEvidenceAudit publishes bounded counts for an owner. Every counted
// Evidence record must independently pass the current Scope Policy stats grant.
func (s *AuthorizedService) DeliverEvidenceAudit(ctx context.Context, selector *scopepolicy.Selector, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	owner, err := s.auth.Owner(ctx)
	if err != nil || !owner {
		return domain.Fail("policy_rejected", "provenance audit requires trusted owner authority")
	}
	repo, err := s.provenanceRepository()
	if err != nil {
		return err
	}
	return repo.DeliverEvidenceAudit(ctx, principal, selector, sink)
}

func (s *AuthorizedService) reviseAssertion(ctx context.Context, selector *scopepolicy.Selector, source, eventID string, expectedVersion int, interpretation, status string) (int, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return 0, err
	}
	if status == "accepted" {
		owner, err := s.auth.Owner(ctx)
		if err != nil || !owner {
			return 0, domain.Fail("policy_rejected", "explicit acceptance requires trusted owner authority")
		}
	}
	intent := struct {
		Selector        *scopepolicy.Selector `json:"selector"`
		Source          string                `json:"source"`
		EventID         string                `json:"event_id"`
		ExpectedVersion int                   `json:"expected_version"`
		Interpretation  string                `json:"interpretation,omitempty"`
		Status          string                `json:"status"`
	}{selector, source, eventID, expectedVersion, interpretation, status}
	if err := s.admit(ctx, intent); err != nil {
		return 0, err
	}
	repo, err := s.provenanceRepository()
	if err != nil {
		return 0, err
	}
	return repo.ReviseAssertion(ctx, principal, selector, source, eventID, expectedVersion, interpretation, status, func(ctx context.Context, candidate json.RawMessage) error {
		return s.admitFinal(ctx, candidate)
	})
}

// ProposeAssertion records an interpretation without accepting it as true.
func (s *AuthorizedService) ProposeAssertion(ctx context.Context, selector *scopepolicy.Selector, source, eventID string, expectedVersion int, interpretation string) (int, error) {
	return s.reviseAssertion(ctx, selector, source, eventID, expectedVersion, interpretation, "proposed")
}

// AcceptAssertion requires trusted owner authority and a current write grant.
// The interpretation must already exist in a proposed version.
func (s *AuthorizedService) AcceptAssertion(ctx context.Context, selector *scopepolicy.Selector, source, eventID string, expectedVersion int) (int, error) {
	return s.reviseAssertion(ctx, selector, source, eventID, expectedVersion, "", "accepted")
}
