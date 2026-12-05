package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These projections deliberately exclude consumer claims and retelling payloads.
// Their stored binding hashes bind the immutable published content without
// hydrating it during erasure discovery.
type erasureSelectionBinding struct {
	OutputID, Actor, CommandID, Fingerprint, KnowledgeID string
	Revision                                             int
	Status, BodyHash, SourcesHash, Members, MembersHash  string
	SourceRefs, RefsHash, BindingHash                    string
	Recorded                                             int64
}

func (p *erasureSeeds) selectionMetadata(ctx context.Context, tx *sql.Tx, id string) (selectionRow, []domain.KnowledgeEvidenceReference, error) {
	var r selectionRow
	err := tx.QueryRowContext(ctx, `SELECT output_id,actor,command_id,fingerprint,knowledge_id,revision,
	 knowledge_status,body_hash,sources_hash,memberships,memberships_hash,source_refs,refs_hash,binding_hash,recorded_at
	 FROM knowledge_selections WHERE output_id=?`, id).Scan(&r.OutputID, &r.Actor, &r.CommandID, &r.Fingerprint, &r.KnowledgeID, &r.Revision,
		&r.KnowledgeStatus, &r.BodyHash, &r.SourcesHash, &r.Members, &r.MembersHash, &r.SourceRefs, &r.RefsHash, &r.BindingHash, &r.Recorded)
	if err != nil {
		return r, nil, erasureNotFound()
	}
	if _, err = domain.NormalizeKnowledgeSelection(domain.KnowledgeSelection{Version: 1, OutputID: r.OutputID, CommandID: r.CommandID,
		KnowledgeID: r.KnowledgeID, Revision: r.Revision}); err != nil || r.OutputID != id || !scopepolicy.Text(r.Actor) || len(r.Actor) > 256 ||
		!selectionEventTime(r.Recorded) || !selectionHash(r.Fingerprint) || !selectionHash(r.BodyHash) || !selectionHash(r.SourcesHash) ||
		!selectionHash(r.MembersHash) || !selectionHash(r.RefsHash) || !selectionHash(r.BindingHash) ||
		knowledgeHash([]byte(r.Members)) != r.MembersHash || knowledgeHash([]byte(r.SourceRefs)) != r.RefsHash {
		return r, nil, erasureNotFound()
	}
	refs, err := selectionReferences(r.SourceRefs)
	if err != nil {
		return r, nil, err
	}
	m, err := loadKnowledgeMetadata(ctx, tx, r.KnowledgeID, r.Revision)
	if err != nil || !selectionCoreBinding(r, m, refs) {
		return r, nil, erasureNotFound()
	}
	if err = p.operationalAuthority(ctx, tx, "knowledge", r.KnowledgeID, int64(r.Revision)); err == nil {
		err = p.structuredAuthority("selection", r.OutputID, r.Members, 1)
	}
	return r, refs, err
}

func (p *erasureSeeds) selectionCopy(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	r, _, err := p.selectionMetadata(ctx, tx, id)
	if err != nil {
		return erasureObjectKey{}, err
	}
	return p.addObject("selection", id, 1, erasureSelectionBinding{r.OutputID, r.Actor, r.CommandID, r.Fingerprint, r.KnowledgeID,
		r.Revision, r.KnowledgeStatus, r.BodyHash, r.SourcesHash, r.Members, r.MembersHash, r.SourceRefs, r.RefsHash, r.BindingHash, r.Recorded})
}

type erasureSelectionEventBinding struct {
	EvidenceID                                        string
	EvidenceVersion                                   int
	Actor, CommandID, Fingerprint, OutputID           string
	SelectionBinding, EventHash, SourceRefs, RefsHash string
	Recorded                                          int64
	BindingHash                                       string
}

func (p *erasureSeeds) selectionEventCopy(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	var r selectionEventRow
	err := tx.QueryRowContext(ctx, `SELECT evidence_id,evidence_version,actor,command_id,fingerprint,output_id,
	 selection_binding_hash,event_metadata_hash,source_refs,refs_hash,recorded_at,binding_hash
	 FROM selection_events WHERE evidence_id=?`, id).Scan(&r.EvidenceID, &r.EvidenceVersion, &r.Actor, &r.CommandID, &r.Fingerprint,
		&r.OutputID, &r.SelectionBinding, &r.EventHash, &r.SourceRefs, &r.RefsHash, &r.Recorded, &r.BindingHash)
	if err != nil {
		return erasureObjectKey{}, erasureNotFound()
	}
	if _, err = domain.NormalizeSelectionEvent(domain.SelectionEvent{Version: 1, EvidenceID: r.EvidenceID, EvidenceVersion: r.EvidenceVersion,
		CommandID: r.CommandID, OutputID: r.OutputID}); err != nil || r.EvidenceID != id || !scopepolicy.Text(r.Actor) || len(r.Actor) > 256 ||
		!selectionEventTime(r.Recorded) || !selectionHash(r.Fingerprint) || !selectionHash(r.SelectionBinding) || !selectionHash(r.EventHash) ||
		!selectionHash(r.RefsHash) || !selectionHash(r.BindingHash) || knowledgeHash([]byte(r.SourceRefs)) != r.RefsHash {
		return erasureObjectKey{}, erasureNotFound()
	}
	selected, refs, err := p.selectionMetadata(ctx, tx, r.OutputID)
	if err != nil || r.SelectionBinding != selected.BindingHash || r.SourceRefs != selected.SourceRefs || r.RefsHash != selected.RefsHash || r.Recorded < selected.Recorded {
		return erasureObjectKey{}, erasureNotFound()
	}
	if err = selectionEventRoots(ctx, tx, r, refs); err != nil {
		return erasureObjectKey{}, err
	}
	if err = p.operationalAuthority(ctx, tx, "evidence", id, 1); err != nil {
		return erasureObjectKey{}, err
	}
	// An association can name a correction Evidence, not just a founding receipt.
	// Multiple interpretations can reuse one Evidence; start at its first version
	// in the unique source chain and preserve earlier independent versions.
	bases, err := erasureDependencies(ctx, tx, `SELECT assertion_id,version FROM assertion_versions WHERE evidence_id=? ORDER BY assertion_id,version`, id)
	if err != nil || len(bases) == 0 {
		return erasureObjectKey{}, erasureNotFound()
	}
	for _, base := range bases {
		if base.id != bases[0].id {
			return erasureObjectKey{}, erasureNotFound()
		}
	}
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT current_version FROM assertions WHERE assertion_id=?", bases[0].id).Scan(&current); err != nil {
		return erasureObjectKey{}, erasureNotFound()
	}
	if err = p.sourceFrom(ctx, tx, domain.ErasureTarget{Kind: "source_root", ID: bases[0].id, ExpectedRevision: current}, bases[0].revision); err != nil {
		return erasureObjectKey{}, err
	}
	key, err := p.addObject("selection_event", id, 1, erasureSelectionEventBinding{r.EvidenceID, r.EvidenceVersion, r.Actor, r.CommandID,
		r.Fingerprint, r.OutputID, r.SelectionBinding, r.EventHash, r.SourceRefs, r.RefsHash, r.Recorded, r.BindingHash})
	if err == nil {
		err = p.addEdge(key, erasureObjectKey{"evidence", id, 1})
	}
	return key, err
}

func (p *erasureSeeds) selectionCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if from.Kind == "knowledge" {
		deps, err := erasureDependencies(ctx, tx, `SELECT output_id,1 FROM knowledge_selections WHERE knowledge_id=? AND revision=? ORDER BY output_id`, from.ID, from.Revision)
		if err != nil {
			return err
		}
		for _, d := range deps {
			key, err := p.selectionCopy(ctx, tx, d.id)
			if err != nil {
				return err
			}
			if err = p.addEdge(from, key); err != nil {
				return err
			}
		}
	}
	var deps []erasureDependency
	var err error
	switch from.Kind {
	case "selection":
		deps, err = erasureDependencies(ctx, tx, `SELECT evidence_id,1 FROM selection_events WHERE output_id=? ORDER BY evidence_id`, from.ID)
	case "evidence":
		// The immutable source projection also detects a corrupted missing reverse
		// root: selectionEventRoots must reject it rather than omit the retelling.
		deps, err = erasureDependencies(ctx, tx, `SELECT evidence_id,1 FROM selection_events e WHERE evidence_id=?1
		 OR EXISTS(SELECT 1 FROM selection_event_roots r WHERE r.event_evidence_id=e.evidence_id AND r.root_evidence_id=?1)
		 OR EXISTS(SELECT 1 FROM json_each(e.source_refs) r WHERE json_extract(r.value,'$.evidence_id')=?1) ORDER BY evidence_id`, from.ID)
	default:
		return nil
	}
	if err != nil {
		return err
	}
	for _, d := range deps {
		key, err := p.selectionEventCopy(ctx, tx, d.id)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}
