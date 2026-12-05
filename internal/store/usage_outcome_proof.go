package store

import (
	"database/sql"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This proof is private until the durable observation and erasure boundary is
// implemented. Callers must hold the authority reservation and transaction and
// retain access timers through commit/publication; no cached receipt is authority.
type usageOutcomeProof struct {
	event      selectionEventMetadata
	selection  selectionRow
	snapshot   knowledgeEchoSnapshot
	roots      []domain.EvidenceRootReference
	assessment *domain.EvidenceAssessmentReceipt
}

func usageOutcomeRoots(snapshot knowledgeEchoSnapshot) ([]domain.EvidenceRootReference, error) {
	echo, _, err := knowledgeSourceEchoCompose(snapshot.m, snapshot.sources, snapshot.associations)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(echo.KnownRootGroups)+len(echo.UnknownSources))
	for _, group := range echo.KnownRootGroups {
		for _, path := range group.Paths {
			if path.SourceRole != "reference_only" && (path.EventEvidenceID == "" || path.OriginalRole != "reference_only") {
				ids = append(ids, group.EvidenceID)
				break
			}
		}
	}
	for _, source := range echo.UnknownSources {
		if source.Role != "reference_only" {
			ids = append(ids, source.EvidenceID)
		}
	}
	slices.SortFunc(ids, strings.Compare)
	ids = slices.Compact(ids)
	if len(ids) > domain.MaxEvidenceAssessmentBasis {
		return nil, knowledgeSaturated()
	}
	roots := make([]domain.EvidenceRootReference, 0, len(ids))
	for _, id := range ids {
		if domain.ValidateID(id) != nil {
			return nil, knowledgeNotFound()
		}
		roots = append(roots, domain.EvidenceRootReference{EvidenceID: id, EvidenceVersion: 1})
	}
	return roots, nil
}

// Prove the observed event, immutable output, current Knowledge revision, and
// original roots behind known retellings in one earliest-lease collector. The
// method/verdict is a separate explicit proposal; an independence assessment
// alone does not manufacture outcome verification or modify Knowledge validity.
func (s *Store) proveUsageOutcome(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, request domain.UsageOutcome, write bool) (usageOutcomeProof, error) {
	var zero usageOutcomeProof
	request, err := domain.NormalizeUsageOutcome(request)
	if err != nil {
		return zero, err
	}
	event, selected, _, err := s.selectionEventProof(a, tx, actor, selector, request.EvidenceID, request.OutputID, write)
	if err != nil {
		return zero, err
	}
	if event.Observed < selected.Recorded {
		return zero, knowledgeNotFound()
	}
	snapshot, err := s.loadKnowledgeEchoSources(a, tx, actor, selector, domain.KnowledgeSourceEchoQuery{
		Version: 1, KnowledgeID: selected.KnowledgeID, ExpectedRevision: selected.Revision,
	}, func(string) error { return nil })
	if err != nil {
		return zero, err
	}
	roots, err := usageOutcomeRoots(snapshot)
	if err != nil {
		return zero, err
	}
	proof := usageOutcomeProof{event: event, selection: selected, snapshot: snapshot, roots: roots}
	if request.Verification != nil {
		row, found, e := evidenceAssessmentLoad(a.ctx, tx, "evidence_id=?", request.EvidenceID)
		if e != nil {
			return zero, e
		}
		if !found {
			return zero, knowledgeNotFound()
		}
		assessment, e := s.evidenceAssessmentStoredProof(a, tx, actor, selector, row, false)
		if e != nil {
			return zero, e
		}
		// Exact equality binds all substantive roots, conservatively including
		// unknown roles. Reference-only paths still require full access proof.
		// An unrelated or incomplete basis cannot justify this
		// selected revision, and a retelling cannot attest its own root.
		if assessment.Kind != "external_check" || !slices.Equal(assessment.IndependentOf, roots) {
			return zero, knowledgeNotFound()
		}
		proof.assessment = &assessment
	}
	if err = proof.recheck(a, tx); err != nil {
		return zero, err
	}
	return proof, nil
}

func (p usageOutcomeProof) recheck(a *selectionEventAccess, tx *sql.Tx) error {
	for _, m := range p.snapshot.metadata {
		if err := knowledgeRecheckHeads(a.ctx, tx, m); err != nil {
			return err
		}
	}
	return invalidationAccessCurrent(a.ctx, tx, a.access)
}
