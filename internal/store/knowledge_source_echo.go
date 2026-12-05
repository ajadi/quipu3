package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var knowledgeSourceEchoFaultSeam func(string) error

func knowledgeSourceEchoFault(phase string) error {
	if knowledgeSourceEchoFaultSeam != nil {
		return knowledgeSourceEchoFaultSeam(phase)
	}
	return nil
}

func knowledgeSourceEchoPath(source domain.KnowledgeEvidenceReference, event string, original domain.KnowledgeEvidenceReference) domain.KnowledgeSourceEchoPath {
	path := domain.KnowledgeSourceEchoPath{
		SourceAssertionID: source.AssertionID, SourceAssertionVersion: source.Version,
		SourceRole: source.Role, EventEvidenceID: event,
	}
	if event != "" {
		path.OriginalAssertionID = original.AssertionID
		path.OriginalAssertionVersion = original.Version
		path.OriginalRole = original.Role
	}
	return path
}

func knowledgeSourceEchoCompose(m knowledgeMetadata, sources []domain.KnowledgeEvidenceReference, associations map[string]*selectionEchoAssociation) (domain.KnowledgeSourceEchoResult, int, error) {
	var zero domain.KnowledgeSourceEchoResult
	result := domain.KnowledgeSourceEchoResult{
		Version: domain.KnowledgeSourceEchoVersion, KnowledgeID: m.id, Revision: m.revision,
		Status: m.status, RecordedAt: time.UnixMicro(m.recorded).UTC(), Sources: sources,
		Associations:    []domain.KnowledgeSourceEchoAssociation{},
		KnownRootGroups: []domain.KnowledgeSourceEchoRootGroup{},
		UnknownSources:  []domain.KnowledgeEvidenceReference{}, Independence: "unknown",
	}
	groups := map[string][]domain.KnowledgeSourceEchoPath{}
	originalRefs := map[string][]domain.KnowledgeEvidenceReference{}
	for _, id := range selectionEchoSortedAssociationKeys(associations) {
		item := associations[id]
		if item == nil {
			continue
		}
		refs, err := selectionReferences(item.row.SourceRefs)
		if err != nil {
			return zero, 0, knowledgeNotFound()
		}
		originalRefs[id] = refs
		result.Associations = append(result.Associations, domain.KnowledgeSourceEchoAssociation{
			EvidenceID: id, EvidenceVersion: 1, OriginalOutputID: item.row.OutputID,
			RecordedAt: time.UnixMicro(item.row.Recorded).UTC(), OriginalSources: refs,
		})
	}
	paths := 0
	for _, source := range sources {
		if associations[source.EvidenceID] == nil {
			continue
		}
		for _, original := range originalRefs[source.EvidenceID] {
			groups[original.EvidenceID] = append(groups[original.EvidenceID], knowledgeSourceEchoPath(source, source.EvidenceID, original))
			paths++
		}
	}
	for _, source := range sources {
		if associations[source.EvidenceID] != nil {
			continue
		}
		if group := groups[source.EvidenceID]; group != nil {
			groups[source.EvidenceID] = append(group, knowledgeSourceEchoPath(source, "", domain.KnowledgeEvidenceReference{}))
		} else {
			result.UnknownSources = append(result.UnknownSources, source)
		}
	}
	groupIDs := make([]string, 0, len(groups))
	for id := range groups {
		groupIDs = append(groupIDs, id)
	}
	slices.Sort(groupIDs)
	for _, id := range groupIDs {
		pathsForRoot := groups[id]
		slices.SortFunc(pathsForRoot, func(a, b domain.KnowledgeSourceEchoPath) int {
			if c := labelCompare(a.SourceAssertionID, b.SourceAssertionID); c != 0 {
				return c
			}
			if c := labelCompare(a.EventEvidenceID, b.EventEvidenceID); c != 0 {
				return c
			}
			return labelCompare(a.OriginalAssertionID, b.OriginalAssertionID)
		})
		result.KnownRootGroups = append(result.KnownRootGroups, domain.KnowledgeSourceEchoRootGroup{EvidenceID: id, EvidenceVersion: 1, Paths: pathsForRoot})
	}
	return result, paths, nil
}

func knowledgeSourceEchoResponse(m knowledgeMetadata, sources []domain.KnowledgeEvidenceReference, associations map[string]*selectionEchoAssociation) (domain.KnowledgeSourceEchoResult, error) {
	var zero domain.KnowledgeSourceEchoResult
	result, paths, err := knowledgeSourceEchoCompose(m, sources, associations)
	if err != nil {
		return zero, err
	}
	if len(result.Associations) > domain.MaxKnowledgeSourceEchoEvents || paths > domain.MaxKnowledgeSourceEchoPaths {
		return zero, knowledgeSaturated()
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > domain.MaxKnowledgeSourceEchoBytes {
		return zero, knowledgeSaturated()
	}
	return result, nil
}

type knowledgeEchoSnapshot struct {
	m            knowledgeMetadata
	sources      []domain.KnowledgeEvidenceReference
	associations map[string]*selectionEchoAssociation
	metadata     []knowledgeMetadata
}

// Both consumers prove the complete current and retained source set in their
// caller's authority reservation and transaction, before composing a response.
func (s *Store) loadKnowledgeEchoSources(a *selectionEventAccess, tx *sql.Tx, reader string, selector *scopepolicy.Selector, query domain.KnowledgeSourceEchoQuery, fault func(string) error) (knowledgeEchoSnapshot, error) {
	var zero knowledgeEchoSnapshot
	m, err := loadKnowledgeMetadata(a.ctx, tx, query.KnowledgeID, query.ExpectedRevision)
	if err != nil {
		return zero, err
	}
	if m.head != query.ExpectedRevision || !knowledgeSourcesCurrent(m) {
		return zero, knowledgeNotFound()
	}
	issued, err := s.knowledgeAuthority(a.ctx, tx, reader, selector, m, "get", false)
	if err != nil {
		return zero, err
	}
	if err = a.merge(tx, issued); err != nil {
		return zero, err
	}
	if err = fault("after_decision"); err != nil {
		return zero, err
	}
	for _, info := range m.sources {
		_, issued, e := s.invalidationSourceAccess(a.ctx, tx, reader, selector, info.ref)
		if e != nil {
			return zero, e
		}
		if err = a.merge(tx, issued); err != nil {
			return zero, err
		}
	}
	out := knowledgeEchoSnapshot{m: m, sources: knowledgeSourceViews(m), metadata: []knowledgeMetadata{m}, associations: map[string]*selectionEchoAssociation{}}
	for _, source := range out.sources {
		if _, seen := out.associations[source.EvidenceID]; seen {
			continue
		}
		if err = invalidationAccessCurrent(a.ctx, tx, a.access); err != nil {
			return zero, err
		}
		item, original, e := s.selectionEchoLoadAssociation(a, tx, reader, selector, source.EvidenceID)
		if e != nil {
			return zero, e
		}
		out.associations[source.EvidenceID] = item
		if item != nil {
			out.metadata = append(out.metadata, original)
		}
	}
	return out, nil
}

// DescribeKnowledgeSourceEcho proves an exact current Knowledge source set and
// every known association before emitting any grouping or capacity result.
func (s *Store) DescribeKnowledgeSourceEcho(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.KnowledgeSourceEchoQuery) (_ domain.KnowledgeSourceEchoResult, retErr error) {
	var zero domain.KnowledgeSourceEchoResult
	query, err := domain.NormalizeKnowledgeSourceEchoQuery(query)
	if err != nil {
		return zero, err
	}
	if _, _, err = knowledgeRequest(reader, selector, "describe_knowledge_source_echo", query); err != nil {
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
	snapshot, err := s.loadKnowledgeEchoSources(&a, tx.tx, reader, selector, query, knowledgeSourceEchoFault)
	if err != nil {
		return zero, err
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = knowledgeSourceEchoFault("before_response"); err != nil {
		return zero, err
	}
	result, err := knowledgeSourceEchoResponse(snapshot.m, snapshot.sources, snapshot.associations)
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
	if err = knowledgeSourceEchoFault("after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return result, nil
}
