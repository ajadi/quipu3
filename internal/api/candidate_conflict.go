package api

import (
	"context"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"time"
)

type conflictCandidateRepository interface {
	PrepareConflictCandidates(context.Context, string, *scopepolicy.Selector, embed.Adapter, retrieval.CandidateCompatibilityProvider, retrieval.CandidateSemanticConfig) (retrieval.CandidateConflictReadAccess, error)
}

// PrepareConflictCandidates requires the same trusted measured composition as
// semantic selection. It does not activate a model or introduce a provider API.
func (s *AuthorizedService) PrepareConflictCandidates(ctx context.Context, selector *scopepolicy.Selector) (retrieval.CandidateConflictReadAccess, error) {
	principal, err := s.principal(ctx)
	if err != nil {
		return nil, err
	}
	repo, ok := s.repo.(conflictCandidateRepository)
	if !ok || s.semantic == nil {
		return nil, domain.Fail("not_available", "conflict candidates are unavailable")
	}
	access, err := repo.PrepareConflictCandidates(ctx, principal, selector, s.semantic.adapter, s.semantic.provider, s.semantic.config)
	if err != nil {
		return nil, err
	}
	if access == nil {
		return nil, domain.Fail("not_available", "conflict candidates are unavailable")
	}
	return access, nil
}

// DeliverConflictCandidates exposes why only through the original publication
// fence. The synchronous sink must honor its context and never reenter Store.
func (s *AuthorizedService) DeliverConflictCandidates(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a publication sink is required")
	}
	access, err := s.PrepareConflictCandidates(ctx, selector)
	if err != nil {
		return err
	}
	result, err := access.Read(ctx, q)
	if err != nil {
		return err
	}
	return access.Publish(ctx, func(action context.Context) error {
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if len(payload) > domain.CandidateDedupMaxBytes {
			return domain.Fail("not_available", "conflict candidates are unavailable")
		}
		if err := action.Err(); err != nil {
			return err
		}
		if deadline, ok := action.Deadline(); !ok || !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return sink(action, payload)
	})
}

// RouteCandidateContradiction recomputes a proposal from authorized snapshots;
// caller-provided classification or similarity never authorizes a write. The
// existing writer independently checks current revisions, endpoints and policy.
func (s *AuthorizedService) RouteCandidateContradiction(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, command domain.ContradictionCommand) (domain.ContradictionReceipt, error) {
	command, err := domain.NormalizeContradiction(command)
	if err != nil {
		return domain.ContradictionReceipt{}, err
	}
	evidence, err := s.checkConflictRoute(ctx, selector, q, retrieval.CandidateRevision{ID: command.LeftID, Revision: command.LeftRevision}, retrieval.CandidateRevision{ID: command.RightID, Revision: command.RightRevision}, true, "none", command.Evidence)
	if err != nil {
		return domain.ContradictionReceipt{}, err
	}
	command.Evidence = evidence
	return s.Contradict(ctx, selector, command)
}

// RouteCandidateReplacement requires explicitly named old/new revisions. No
// classifier result, confidence, provenance or time stamp implies replacement.
func (s *AuthorizedService) RouteCandidateReplacement(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, command domain.SupersessionCommand) (domain.SupersessionReceipt, error) {
	command, err := domain.NormalizeSupersession(command)
	if err != nil {
		return domain.SupersessionReceipt{}, err
	}
	evidence, err := s.checkConflictRoute(ctx, selector, q, retrieval.CandidateRevision{ID: command.OldID, Revision: command.OldRevision}, retrieval.CandidateRevision{ID: command.NewID, Revision: command.NewRevision}, false, command.Signal, command.Evidence)
	if err != nil {
		return domain.SupersessionReceipt{}, err
	}
	command.Evidence = evidence
	return s.Supersede(ctx, selector, command)
}

func (s *AuthorizedService) checkConflictRoute(ctx context.Context, selector *scopepolicy.Selector, q domain.CandidateDedupQuery, left, right retrieval.CandidateRevision, requireConflict bool, signal, callerEvidence string) (string, error) {
	access, err := s.PrepareConflictCandidates(ctx, selector)
	if err != nil {
		return "", err
	}
	result, err := access.Read(ctx, q)
	if err != nil {
		return "", err
	}
	matched := false
	var selected retrieval.CandidateConflictProposal
	for _, proposal := range result.Proposals {
		p := proposal.Pair
		if (p.Left == left && p.Right == right || p.Left == right && p.Right == left) && (!requireConflict || proposal.Decision.Status == "contradiction") {
			matched = true
			selected = proposal
			break
		}
	}
	if !matched {
		return "", domain.Fail("not_available", "conflict route is unavailable")
	}
	// Persist reproducible, version-bound why evidence in the existing edge.
	// The exact prior content remains in participant history; no extra raw copy
	// or free-form classifier output becomes a durable authority credential.
	evidence, err := json.Marshal(struct {
		Version           int                               `json:"version"`
		Pair              retrieval.SemanticCandidatePair   `json:"candidate_pair"`
		Configuration     retrieval.CandidateSemanticConfig `json:"configuration"`
		Classifier        string                            `json:"classifier"`
		Compatibility     string                            `json:"compatibility_provider"`
		Status            string                            `json:"status"`
		Reason            string                            `json:"classification_reason"`
		ReplacementSignal string                            `json:"replacement_signal"`
		CallerEvidence    string                            `json:"caller_evidence"`
	}{1, selected.Pair, result.Semantic.Configuration, result.Classifier, result.Semantic.Compatibility, selected.Decision.Status, selected.Decision.Reason, signal, callerEvidence})
	if err != nil || len(evidence) > 2048 {
		return "", domain.Fail("not_available", "conflict route evidence exceeds its bound")
	}
	// Fence the decision before handing off to the independent durable writer;
	// do not reenter it inside Publish's authority lock.
	if err := access.Publish(ctx, func(action context.Context) error { return action.Err() }); err != nil {
		return "", err
	}
	return string(evidence), nil
}
