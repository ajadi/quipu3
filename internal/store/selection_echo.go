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

var selectionEchoFaultSeam func(string) error

func selectionEchoFault(phase string) error {
	if selectionEchoFaultSeam != nil {
		return selectionEchoFaultSeam(phase)
	}
	return nil
}

type selectionEchoAssociation struct {
	row     selectionEventRow
	roots   []domain.SelectionEchoRoot
	outputs map[string]struct{}
}

func selectionEchoSortedKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// A nil association means no retained parent and no orphan child witness.
// Its direct Evidence source remains unknown, never independently verified.
func (s *Store) selectionEchoLoadAssociation(a *selectionEventAccess, tx *sql.Tx, reader string, selector *scopepolicy.Selector, id string) (*selectionEchoAssociation, knowledgeMetadata, error) {
	var zero knowledgeMetadata
	r, found, err := selectionEventLoad(a.ctx, tx, "evidence_id=?", id)
	if err != nil {
		return nil, zero, err
	}
	if !found {
		var orphan bool
		if err = tx.QueryRowContext(a.ctx, "SELECT EXISTS(SELECT 1 FROM selection_event_roots WHERE event_evidence_id=?)", id).Scan(&orphan); err != nil {
			return nil, zero, err
		}
		if orphan {
			return nil, zero, knowledgeNotFound()
		}
		return nil, zero, nil
	}
	refs, err := r.validate()
	if err != nil || r.EvidenceID != id {
		return nil, zero, knowledgeNotFound()
	}
	ev, selection, m, err := s.selectionEventProof(a, tx, reader, selector, id, r.OutputID, false)
	if err != nil {
		return nil, zero, err
	}
	encoded, err := json.Marshal(ev)
	if err != nil || r.Event != string(encoded) || r.SelectionBinding != selection.BindingHash || r.SourceRefs != selection.SourceRefs || ev.Observed < selection.Recorded {
		return nil, zero, knowledgeNotFound()
	}
	if err = selectionEventRoots(a.ctx, tx, r, refs); err != nil {
		return nil, zero, err
	}
	roots := make([]domain.SelectionEchoRoot, 0, len(refs))
	seen := map[string]struct{}{}
	for _, ref := range refs {
		if _, ok := seen[ref.EvidenceID]; ok {
			continue
		}
		seen[ref.EvidenceID] = struct{}{}
		roots = append(roots, domain.SelectionEchoRoot{EvidenceID: ref.EvidenceID, EvidenceVersion: ref.EvidenceVer})
	}
	slices.SortFunc(roots, func(x, y domain.SelectionEchoRoot) int { return labelCompare(x.EvidenceID, y.EvidenceID) })
	return &selectionEchoAssociation{row: r, roots: roots, outputs: map[string]struct{}{}}, m, nil
}

func labelCompare(x, y string) int {
	if x < y {
		return -1
	}
	if x > y {
		return 1
	}
	return 0
}

func selectionEchoResponse(receipts []domain.KnowledgeSelectionReceipt, direct map[string]map[string]struct{}, associations map[string]*selectionEchoAssociation) (domain.SelectionEchoResult, error) {
	var zero domain.SelectionEchoResult
	result := domain.SelectionEchoResult{
		Version: domain.SelectionEchoVersion, Selections: receipts,
		Retellings: []domain.SelectionEchoRetelling{}, UnknownEvidenceIDs: []string{},
		KnownRootGroups: []domain.SelectionEchoRootGroup{}, Independence: "unknown",
	}
	groups := map[string]map[string]struct{}{}
	retellings := 0
	expanded := 0
	for _, id := range selectionEchoSortedAssociationKeys(associations) {
		a := associations[id]
		if a == nil {
			continue
		}
		retellings++
		outputs := selectionEchoSortedKeys(a.outputs)
		result.Retellings = append(result.Retellings, domain.SelectionEchoRetelling{
			EvidenceID: id, EvidenceVersion: 1, OriginalOutputID: a.row.OutputID,
			RecordedAt: time.UnixMicro(a.row.Recorded).UTC(), Roots: a.roots, OutputIDs: outputs,
		})
		for _, root := range a.roots {
			if groups[root.EvidenceID] == nil {
				groups[root.EvidenceID] = map[string]struct{}{}
			}
			for _, output := range outputs {
				groups[root.EvidenceID][output] = struct{}{}
				expanded++ // one (queried output, associated event, original root) tuple
			}
		}
	}
	for _, id := range selectionEchoSortedDirectKeys(direct) {
		if group := groups[id]; group != nil {
			for output := range direct[id] {
				group[output] = struct{}{}
			}
		} else if associations[id] == nil {
			result.UnknownEvidenceIDs = append(result.UnknownEvidenceIDs, id)
		}
	}
	for _, id := range selectionEchoSortedGroupKeys(groups) {
		result.KnownRootGroups = append(result.KnownRootGroups, domain.SelectionEchoRootGroup{EvidenceID: id, EvidenceVersion: 1, OutputIDs: selectionEchoSortedKeys(groups[id])})
	}
	if retellings > domain.MaxSelectionEchoAssociations || expanded > domain.MaxSelectionEchoExpandedRefs {
		return zero, knowledgeSaturated()
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > domain.MaxSelectionEchoResponseBytes {
		return zero, knowledgeSaturated()
	}
	return result, nil
}

func selectionEchoSortedAssociationKeys(values map[string]*selectionEchoAssociation) []string {
	keys := make(map[string]struct{}, len(values))
	for id := range values {
		keys[id] = struct{}{}
	}
	return selectionEchoSortedKeys(keys)
}
func selectionEchoSortedDirectKeys(values map[string]map[string]struct{}) []string {
	keys := make(map[string]struct{}, len(values))
	for id := range values {
		keys[id] = struct{}{}
	}
	return selectionEchoSortedKeys(keys)
}
func selectionEchoSortedGroupKeys(values map[string]map[string]struct{}) []string {
	return selectionEchoSortedDirectKeys(values)
}

// DescribeSelectionEcho is a metadata-only, GET-only view. No partial group is
// released if any selected or associated source becomes inaccessible.
func (s *Store) DescribeSelectionEcho(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.SelectionEchoQuery) (_ domain.SelectionEchoResult, retErr error) {
	var zero domain.SelectionEchoResult
	query, err := domain.NormalizeSelectionEchoQuery(query)
	if err != nil {
		return zero, err
	}
	if _, _, err = knowledgeRequest(reader, selector, "describe_selection_echo", query); err != nil {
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
	receipts := make([]domain.KnowledgeSelectionReceipt, 0, len(query.OutputIDs))
	metadata := make([]knowledgeMetadata, 0, len(query.OutputIDs))
	direct := map[string]map[string]struct{}{}
	associations := map[string]*selectionEchoAssociation{}
	directRefs := 0
	for _, output := range query.OutputIDs {
		if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
			return zero, err
		}
		r, err := selectionLineageLoad(a.ctx, tx.tx, output)
		if err != nil {
			return zero, err
		}
		refs, err := r.validate()
		if err != nil {
			return zero, err
		}
		m, err := loadKnowledgeMetadata(a.ctx, tx.tx, r.KnowledgeID, r.Revision)
		if err != nil || !selectionCoreBinding(r, m, refs) {
			return zero, knowledgeNotFound()
		}
		for _, object := range []string{m.id, output} {
			point := m
			point.id = object
			issued, e := s.knowledgeAuthority(a.ctx, tx.tx, reader, selector, point, "get", false)
			if e != nil {
				return zero, e
			}
			if err = a.merge(tx.tx, issued); err != nil {
				return zero, err
			}
			if err = selectionEchoFault("after_decision"); err != nil {
				return zero, err
			}
		}
		for _, info := range m.sources {
			_, issued, e := s.invalidationSourceAccess(a.ctx, tx.tx, reader, selector, info.ref)
			if e != nil {
				return zero, e
			}
			if err = a.merge(tx.tx, issued); err != nil {
				return zero, err
			}
		}
		metadata = append(metadata, m)
		receipts = append(receipts, r.receipt(refs))
		directRefs += len(refs)
		for _, ref := range refs {
			if direct[ref.EvidenceID] == nil {
				direct[ref.EvidenceID] = map[string]struct{}{}
			}
			direct[ref.EvidenceID][output] = struct{}{}
			if _, seen := associations[ref.EvidenceID]; seen {
				if a := associations[ref.EvidenceID]; a != nil {
					a.outputs[output] = struct{}{}
				}
				continue
			}
			item, original, e := s.selectionEchoLoadAssociation(&a, tx.tx, reader, selector, ref.EvidenceID)
			if e != nil {
				return zero, e
			}
			associations[ref.EvidenceID] = item
			if item != nil {
				item.outputs[output] = struct{}{}
				metadata = append(metadata, original)
			}
		}
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = selectionEchoFault("before_response"); err != nil {
		return zero, err
	}
	if directRefs > domain.MaxSelectionEchoDirectRefs {
		return zero, knowledgeSaturated()
	}
	result, err := selectionEchoResponse(receipts, direct, associations)
	if err != nil {
		return zero, err
	}
	for _, m := range metadata {
		if err = knowledgeRecheckHeads(work, tx.tx, m); err != nil {
			return zero, err
		}
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = selectionEchoFault("after_close"); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return result, nil
}
