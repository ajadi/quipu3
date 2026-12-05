package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func memoryEntityRule(w *memoryWork) *memorypolicy.EntityRule {
	if w.effect.Graph == nil || w.effect.Graph.Proposal == nil {
		return nil
	}
	for i := range w.config.EntityRules {
		if w.config.EntityRules[i].Property == w.effect.Graph.Proposal.Property {
			return &w.config.EntityRules[i]
		}
	}
	return nil
}

func memoryEntitySelector(w *memoryWork) *scopepolicy.Selector {
	selector := memorySelector(w.binding.CurrentProject, w.binding.Memberships)
	if rule := memoryEntityRule(w); rule != nil {
		selector.RelatedScopes = append(selector.RelatedScopes, rule.RelatedScopes...)
		slices.Sort(selector.RelatedScopes)
		selector.RelatedScopes = slices.Compact(selector.RelatedScopes)
	}
	return selector
}

func (s *Store) memoryGraphAccess(ctx context.Context, tx *sql.Tx, w *memoryWork, operation string) (*authorizedAccess, error) {
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	decision, err := snapshot.Resolve(w.principal, memoryEntitySelector(w), operation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &authorizedAccess{store: s, snapshot: snapshot, decision: decision}, nil
}

func memoryEntityBinding(w *memoryWork, label memorypolicy.EntityLabel) *memorypolicy.EntityBinding {
	for i := range w.config.EntityBindings {
		b := &w.config.EntityBindings[i]
		if b.Label == label.Label && b.Kind == label.Kind {
			return b
		}
	}
	return nil
}

// Every bound object is authorized before its kind is loaded. All bindings are
// preflighted before new entities, so incompatible kinds produce candidates
// without leaving partially populated graphs.
func (s *Store) memoryApplyEntities(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	g, err := memorypolicy.ExtractEntities(w.candidate, w.config)
	if err != nil || g == nil {
		return err
	}
	w.effect.Graph = g
	source := memorypolicy.Reference{Kind: "atom", ID: w.effect.CandidateID, Version: w.effect.CandidateRevision}
	g.Sources = slices.Clone(w.effect.Sources)
	if source.ID != "" && source.Version > 0 {
		g.Sources = append(g.Sources, source)
	}
	if g.Proposal == nil {
		return nil
	}
	proposal := g.Proposal
	labels := []memorypolicy.EntityLabel{proposal.Subject, proposal.Object}
	ids := make([]string, 2)
	read, err := s.memoryGraphAccess(ctx, tx, w, "get")
	if err != nil {
		return err
	}
	relation, err := s.memoryGraphAccess(ctx, tx, w, "relation_write")
	if err != nil {
		return err
	}
	// Authorize both endpoints before consulting any endpoint payload.
	for _, label := range labels {
		if binding := memoryEntityBinding(w, label); binding != nil {
			if _, ok := read.decision.Permissions[binding.ID]; !ok {
				return domain.Fail("policy_rejected", "entity binding is unavailable")
			}
			if _, ok := relation.decision.Permissions[binding.ID]; !ok {
				return domain.Fail("policy_rejected", "entity binding is unavailable")
			}
			if read.snapshot.Objects[binding.ID].Revision != binding.Revision {
				return domain.Fail("conflict", "entity binding revision differs")
			}
		}
	}
	if err = read.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = relation.currentUsing(ctx, tx); err != nil {
		return err
	}
	for i, label := range labels {
		if binding := memoryEntityBinding(w, label); binding != nil {
			var kind string
			if err = tx.QueryRowContext(ctx, "SELECT kind FROM atoms WHERE id=?", binding.ID).Scan(&kind); err != nil {
				return domain.Fail("not_available", "entity binding is unavailable")
			}
			if kind != label.Kind {
				g.Status, g.Reason = "candidate", "incompatible_bound_kind"
				return nil
			}
			ids[i] = binding.ID
		}
	}
	if err = read.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = relation.currentUsing(ctx, tx); err != nil {
		return err
	}
	rule := memoryEntityRule(w)
	if rule == nil {
		return domain.Fail("conflict", "entity rule binding differs")
	}
	dependencies := []scopepolicy.Source{{ID: source.ID, Revision: source.Version, Role: "substantive"}}
	for i, label := range labels {
		if ids[i] == "" {
			raw, _ := json.Marshal(struct {
				Version int                      `json:"version"`
				State   string                   `json:"state"`
				Entity  memorypolicy.EntityLabel `json:"entity"`
				Sources []memorypolicy.Reference `json:"sources"`
			}{1, "proposed", label, g.Sources})
			ids[i] = MemoryCandidateID("entity/v1", w.id+"\x00"+label.Kind+"\x00"+label.Label)
			if err = s.memoryCreateGraphAtom(ctx, tx, w, ids[i], label.Kind, string(raw), dependencies, nil, "", rule.Reason); err != nil {
				return err
			}
		}
		version := int64(1)
		if b := memoryEntityBinding(w, label); b != nil {
			version = b.Revision
		}
		g.Entities = append(g.Entities, memorypolicy.Reference{Kind: "atom", ID: ids[i], Version: version})
	}
	raw, _ := json.Marshal(struct {
		Version  int                          `json:"version"`
		State    string                       `json:"state"`
		Proposal *memorypolicy.EntityProposal `json:"proposal"`
		Sources  []memorypolicy.Reference     `json:"sources"`
	}{1, "proposed", proposal, g.Sources})
	id := MemoryCandidateID("entity-relation/v1", w.id)
	if err = s.memoryCreateGraphAtom(ctx, tx, w, id, "relationship", string(raw), dependencies, ids, proposal.RelationType, rule.Reason); err != nil {
		return err
	}
	g.Relation = &memorypolicy.Reference{Kind: "atom", ID: id, Version: 1}
	return s.memoryGraphPublication(ctx, tx, w)
}

func (s *Store) memoryCreateGraphAtom(ctx context.Context, tx *sql.Tx, w *memoryWork, id, kind, content string, sources []scopepolicy.Source, endpoints []string, relationType, reason string) error {
	operation := "write"
	if len(endpoints) != 0 {
		operation = "relation_write"
	}
	access, err := s.memoryGraphAccess(ctx, tx, w, operation)
	if err != nil {
		return err
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	proposal := w.effect.Graph.Proposal
	atom := domain.Atom{ID: id, Kind: kind, MemoryClass: "semantic", Content: content, Value: domain.LegacyUnknownValueProfile(), Provenance: domain.Provenance{Author: w.principal, SourceAct: "memory_policy/entity-v1", Reference: w.id}, ValidFrom: proposal.ValidFrom, ValidUntil: proposal.ValidUntil, CreatedAt: at, UpdatedAt: at, Status: "active", Revision: 1}
	_, err = access.createUsing(ctx, tx, scopepolicy.Creation{Atom: atom, EventID: MemoryCandidateID("entity-event/v1", id), Memberships: w.binding.Memberships, Dependencies: sources, Endpoints: endpoints, RelationType: relationType, Reason: reason}, s.soloMemoryAdmission(ctx, tx, w), w.binding.Memberships, func() error {
		w.soloEpochDelta += 1 + int64(len(w.binding.Memberships))
		return s.soloMemoryAuthority(ctx, tx, w)
	})
	return err
}

// The same current endpoint/source proof constrains durable effect admission and
// its post-commit return. No permission at ingestion substitutes for this check.
func (s *Store) memoryGraphPublication(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	g := w.effect.Graph
	if g == nil || g.Proposal == nil {
		return nil
	}
	refs := slices.Clone(g.Entities)
	if g.Relation != nil {
		refs = append(refs, *g.Relation)
	}
	// Incompatible visible kinds still disclose observations about exact bound
	// objects. Their original witnesses remain required without a graph edge.
	for _, label := range []memorypolicy.EntityLabel{g.Proposal.Subject, g.Proposal.Object} {
		if b := memoryEntityBinding(w, label); b != nil {
			refs = append(refs, memorypolicy.Reference{Kind: "atom", ID: b.ID, Version: b.Revision})
		}
	}
	if len(refs) == 0 {
		return nil
	}
	read, err := s.memoryGraphAccess(ctx, tx, w, "get")
	if err != nil {
		return err
	}
	relation, err := s.memoryGraphAccess(ctx, tx, w, "relation_write")
	if err != nil {
		return err
	}
	for _, access := range []*authorizedAccess{read, relation} {
		for _, ref := range refs {
			if _, ok := access.decision.Permissions[ref.ID]; !ok {
				return domain.Fail("policy_rejected", "graph result publication rejected")
			}
			if access.snapshot.Objects[ref.ID].Revision != ref.Version {
				return domain.Fail("conflict", "graph result revision differs")
			}
		}
	}
	if err = read.currentUsing(ctx, tx); err != nil {
		return err
	}
	return relation.currentUsing(ctx, tx)
}
