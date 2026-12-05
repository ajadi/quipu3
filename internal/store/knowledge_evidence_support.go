package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var knowledgeEvidenceSupportFaultSeam func(string) error

func knowledgeEvidenceSupportFault(phase string) error {
	if knowledgeEvidenceSupportFaultSeam != nil {
		return knowledgeEvidenceSupportFaultSeam(phase)
	}
	return nil
}

func knowledgeEvidenceSupportResponse(echo domain.KnowledgeSourceEchoResult, paths int, assessments map[string]*domain.EvidenceAssessmentReceipt) (domain.KnowledgeEvidenceSupportResult, error) {
	var zero domain.KnowledgeEvidenceSupportResult
	result := domain.KnowledgeEvidenceSupportResult{
		Version: 1, KnowledgeID: echo.KnowledgeID, Revision: echo.Revision, Status: echo.Status, RecordedAt: echo.RecordedAt,
		Sources: echo.Sources, Associations: echo.Associations, KnownRootGroups: []domain.KnowledgeEvidenceRootGroup{},
		UnknownSources: []domain.KnowledgeEvidenceReference{}, Independence: "unknown",
	}
	groups := map[string]domain.KnowledgeEvidenceRootGroup{}
	for _, group := range echo.KnownRootGroups {
		groups[group.EvidenceID] = domain.KnowledgeEvidenceRootGroup{KnowledgeSourceEchoRootGroup: group, Kind: "unknown"}
	}
	for _, source := range echo.UnknownSources {
		if assessments[source.EvidenceID] == nil {
			result.UnknownSources = append(result.UnknownSources, source)
			continue
		}
		group, exists := groups[source.EvidenceID]
		if !exists {
			group = domain.KnowledgeEvidenceRootGroup{KnowledgeSourceEchoRootGroup: domain.KnowledgeSourceEchoRootGroup{EvidenceID: source.EvidenceID, EvidenceVersion: 1, Paths: []domain.KnowledgeSourceEchoPath{}}}
		}
		group.Paths = append(group.Paths, knowledgeSourceEchoPath(source, "", domain.KnowledgeEvidenceReference{}))
		groups[source.EvidenceID] = group
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		group := groups[id]
		if assessment := assessments[id]; assessment != nil {
			group.Kind, group.Assessment = assessment.Kind, assessment
			if assessment.Kind == "external_check" {
				result.OwnerAttestedExternalChecks++
			}
		}
		result.KnownRootGroups = append(result.KnownRootGroups, group)
	}
	result.EvidenceLineCount = len(result.KnownRootGroups)
	if len(result.Associations) > domain.MaxKnowledgeSourceEchoEvents || paths > domain.MaxKnowledgeSourceEchoPaths || len(groups) > domain.MaxKnowledgeSourceEchoPaths {
		return zero, knowledgeSaturated()
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > domain.MaxKnowledgeSourceEchoBytes {
		return zero, knowledgeSaturated()
	}
	return result, nil
}

// DescribeKnowledgeEvidenceSupport holds one complete authority proof through
// the final ACK. Classification adds explicit owner attestations, not inferred
// truth, mutual independence, or extra support for repeated retellings.
func (s *Store) DescribeKnowledgeEvidenceSupport(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.KnowledgeEvidenceSupportQuery) (_ domain.KnowledgeEvidenceSupportResult, retErr error) {
	var zero domain.KnowledgeEvidenceSupportResult
	query, err := domain.NormalizeKnowledgeSourceEchoQuery(query)
	if err != nil {
		return zero, err
	}
	if _, _, err = knowledgeRequest(reader, selector, "describe_knowledge_evidence_support", query); err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	snapshot, err := s.loadKnowledgeEchoSources(&a, tx.tx, reader, selector, query, knowledgeEvidenceSupportFault)
	if err != nil {
		return zero, err
	}
	echo, paths, err := knowledgeSourceEchoCompose(snapshot.m, snapshot.sources, snapshot.associations)
	if err != nil {
		return zero, err
	}
	ids := make([]string, 0, len(echo.KnownRootGroups)+len(echo.UnknownSources))
	for _, group := range echo.KnownRootGroups {
		ids = append(ids, group.EvidenceID)
	}
	for _, source := range echo.UnknownSources {
		ids = append(ids, source.EvidenceID)
	}
	slices.SortFunc(ids, strings.Compare)
	ids = slices.Compact(ids)
	assessments := map[string]*domain.EvidenceAssessmentReceipt{}
	for _, id := range ids {
		if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
			return zero, err
		}
		row, found, e := evidenceAssessmentLoad(a.ctx, tx.tx, "evidence_id=?", id)
		if e != nil {
			return zero, e
		}
		if !found {
			var orphan bool
			if e = tx.tx.QueryRowContext(a.ctx, `SELECT EXISTS(SELECT 1 FROM evidence_assessment_basis WHERE assessed_evidence_id=?)`, id).Scan(&orphan); e != nil {
				return zero, e
			}
			if orphan {
				return zero, knowledgeNotFound()
			}
			continue
		}
		receipt, e := s.evidenceAssessmentStoredProof(&a, tx.tx, reader, selector, row, false)
		if e != nil {
			return zero, e
		}
		assessments[id] = &receipt
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = knowledgeEvidenceSupportFault("before_response"); err != nil {
		return zero, err
	}
	result, err := knowledgeEvidenceSupportResponse(echo, paths, assessments)
	if err != nil {
		return zero, err
	}
	for _, point := range snapshot.metadata {
		if err = knowledgeRecheckHeads(work, tx.tx, point); err != nil {
			return zero, err
		}
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeEvidenceSupportFault("after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return result, nil
}
