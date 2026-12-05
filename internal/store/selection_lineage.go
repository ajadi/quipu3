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

var selectionLineageFaultSeam func(string) error

func selectionLineageFault(phase string) error {
	if selectionLineageFaultSeam != nil {
		return selectionLineageFaultSeam(phase)
	}
	return nil
}

func selectionLineageLoad(ctx context.Context, tx *sql.Tx, output string) (selectionRow, error) {
	var r selectionRow
	err := tx.QueryRowContext(ctx, "SELECT "+selectionColumns+" FROM knowledge_selections WHERE output_id=?", output).
		Scan(&r.OutputID, &r.Actor, &r.CommandID, &r.Fingerprint, &r.KnowledgeID, &r.Revision, &r.KnowledgeStatus, &r.BodyHash, &r.SourcesHash, &r.Members,
			&r.MembersHash, &r.SourceRefs, &r.RefsHash, &r.BindingHash, &r.ConsumerClaim, &r.Recorded)
	if current := supersessionContextCurrent(ctx); current != nil {
		return r, current
	}
	if err != nil || r.OutputID != output {
		return r, knowledgeNotFound()
	}
	return r, nil
}

func selectionLineageResponse(receipts []domain.KnowledgeSelectionReceipt) (domain.KnowledgeSelectionLineage, error) {
	var zero domain.KnowledgeSelectionLineage
	if len(receipts) < 1 || len(receipts) > domain.MaxSelectionLineageOutputs {
		return zero, knowledgeSaturated()
	}
	groups := map[string][]string{}
	refs := 0
	for _, receipt := range receipts {
		refs += len(receipt.Sources)
		for _, ref := range receipt.Sources {
			groups[ref.EvidenceID] = append(groups[ref.EvidenceID], receipt.OutputID)
		}
	}
	if refs > domain.MaxSelectionLineageRoots || len(groups) > domain.MaxSelectionLineageRoots {
		return zero, knowledgeSaturated()
	}
	response := domain.KnowledgeSelectionLineage{Version: 1, Receipts: receipts, Independence: "unknown", Roots: []domain.KnowledgeSelectionLineageRoot{}}
	for id, outputs := range groups {
		slices.Sort(outputs)
		response.Roots = append(response.Roots, domain.KnowledgeSelectionLineageRoot{EvidenceID: id, EvidenceVer: 1, OutputIDs: slices.Compact(outputs)})
	}
	slices.SortFunc(response.Roots, func(a, b domain.KnowledgeSelectionLineageRoot) int {
		if a.EvidenceID < b.EvidenceID {
			return -1
		}
		if a.EvidenceID > b.EvidenceID {
			return 1
		}
		return 0
	})
	raw, err := json.Marshal(response)
	if err != nil || len(raw) > domain.MaxSelectionLineageBytes {
		return zero, knowledgeSaturated()
	}
	return response, nil
}

// GET-only inspection holds one authority/connection reservation through return
// admission. External serialization/delivery after returning is outside it.
func (s *Store) DescribeKnowledgeSelectionLineage(parent context.Context, reader string, selector *scopepolicy.Selector, query domain.KnowledgeSelectionLineageQuery) (_ domain.KnowledgeSelectionLineage, retErr error) {
	var zero domain.KnowledgeSelectionLineage
	query, err := domain.NormalizeKnowledgeSelectionLineage(query)
	if err != nil {
		return zero, err
	}
	if _, _, err = knowledgeRequest(reader, selector, "describe_selection_lineage", query); err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	access := knowledgeAccess{}
	work := ctx
	var cancels []context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()
	merge := func(issued knowledgeAccess) error {
		invalidationMergeAccess(&access, issued)
		expiry = access.expires
		// Retain an existing earlier native timer. Equality still installs a
		// timer; every created timer survives until the operation ends.
		if deadline, ok := work.Deadline(); !ok || !deadline.Before(expiry) {
			clipped, cancel := context.WithDeadline(work, expiry)
			cancels = append(cancels, cancel)
			work = clipped
		}
		if err := invalidationAccessCurrent(work, transaction.tx, access); err != nil {
			return err
		}
		if err := selectionLineageFault("after_decision"); err != nil {
			return err
		}
		return invalidationAccessCurrent(work, transaction.tx, access)
	}
	metadata := make([]knowledgeMetadata, 0, len(query.OutputIDs))
	receipts := make([]domain.KnowledgeSelectionReceipt, 0, len(query.OutputIDs))
	for _, output := range query.OutputIDs {
		if err = invalidationAccessCurrent(work, transaction.tx, access); err != nil {
			return zero, err
		}
		r, err := selectionLineageLoad(work, transaction.tx, output)
		if err != nil {
			return zero, err
		}
		refs, err := r.validate()
		if err != nil {
			return zero, err
		}
		m, err := loadKnowledgeMetadata(work, transaction.tx, r.KnowledgeID, r.Revision)
		if err != nil || !selectionCoreBinding(r, m, refs) {
			return zero, knowledgeNotFound()
		}
		// The caller reads another actor's recorded receipt as themselves.
		issued, err := s.knowledgeAuthority(work, transaction.tx, reader, selector, m, "get", false)
		if err != nil {
			return zero, err
		}
		if err = merge(issued); err != nil {
			return zero, err
		}
		destination := m
		destination.id = output
		issued, err = s.knowledgeAuthority(work, transaction.tx, reader, selector, destination, "get", false)
		if err != nil {
			return zero, err
		}
		if err = merge(issued); err != nil {
			return zero, err
		}
		for _, info := range m.sources {
			_, issued, err = s.invalidationSourceAccess(work, transaction.tx, reader, selector, info.ref)
			if err != nil {
				return zero, err
			}
			if err = merge(issued); err != nil {
				return zero, err
			}
		}
		metadata = append(metadata, m)
		receipts = append(receipts, r.receipt(refs))
	}
	work, err = transaction.arm(expiry)
	if err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = selectionLineageFault("before_response"); err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	response, err := selectionLineageResponse(receipts)
	if err != nil {
		return zero, err
	}
	for _, m := range metadata {
		if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
			return zero, err
		}
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = selectionLineageFault("after_close"); err != nil {
		return zero, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, err
	}
	return response, nil
}
