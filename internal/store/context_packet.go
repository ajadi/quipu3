package store

import (
	"context"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverContextPacket is a read-only composition boundary. Every constituent
// is proven under one reserved transaction, held through synchronous delivery.
// It neither builds representations nor records selections as a side effect.
func (s *Store) DeliverContextPacket(parent context.Context, principal string, entry contextpolicy.Entry, profile retrieval.ContextProfile, sink func(context.Context, []byte) error) (retErr error) {
	return s.deliverContextPacket(parent, principal, "", "", entry, profile, sink)
}

func (s *Store) deliverContextPacket(parent context.Context, principal, token, project string, entry contextpolicy.Entry, profile retrieval.ContextProfile, sink func(context.Context, []byte) error) (retErr error) {
	profile, err := retrieval.NormalizeContextProfile(entry, profile)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("Context Packet publication sink is required")
	}
	selector := entry.AuthoritySelector()
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	var grant clientGrant
	if project != "" {
		grant, err = s.validClientGrant(ctx, tx.tx, token, project, "read", time.Now().UTC())
		if err != nil {
			return err
		}
		principal = grant.Owner
		ctx = context.WithValue(ctx, clientProjectReadKey{}, project)
		a.ctx = ctx
	}
	_, issued, err := s.selectedReadAuthority(ctx, tx.tx, principal, &selector)
	if err != nil {
		return err
	}
	if err = a.merge(tx.tx, issued); err != nil {
		return err
	}
	if project != "" {
		if err = a.merge(tx.tx, knowledgeAccess{expires: time.UnixMicro(grant.Expires).UTC()}); err != nil {
			return err
		}
	}
	assembly, err := s.assembleContextPacket(&a, tx, principal, entry, profile)
	if err != nil {
		return err
	}
	p, metadata, hydrations := assembly.packet, assembly.metadata, assembly.hydrations
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	for i, hydrate := range hydrations {
		if hydrate != nil {
			if err = hydrate(work, &p.Items[i]); err != nil {
				return err
			}
		}
	}
	raw, err := retrieval.FitContextPacket(entry, p)
	if err != nil {
		return err
	}
	if err = knowledgeFault("before_publish"); err != nil {
		return err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return err
	}
	for _, m := range metadata {
		if err = knowledgeRecheckHeads(work, tx.tx, m); err != nil {
			return err
		}
	}
	if err = tx.check(); err != nil {
		return err
	}
	if project != "" {
		current, err := s.validClientGrant(work, tx.tx, token, project, "read", time.Now().UTC())
		if err != nil {
			return err
		}
		if current.ID != grant.ID || current.Revision != grant.Revision {
			return domain.Fail("policy_rejected", "client grant changed")
		}
	}
	if err = sink(work, raw); err != nil {
		return tx.contextError(err)
	}
	if project != "" {
		if _, err = s.validClientGrant(work, tx.tx, token, project, "read", time.Now().UTC()); err != nil {
			return err
		}
	}
	return a.access.current(work, tx.tx, tx)
}

// contextPacketAssembly keeps deferred content hydration beside the metadata
// proven in the caller's reserved transaction. Durable context callers can use
// the same proof without opening another transaction or publishing content.
type contextPacketAssembly struct {
	packet        retrieval.ContextPacket
	metadata      []knowledgeMetadata
	hydrations    []func(context.Context, *retrieval.ContextPacketItem) error
	graphSnapshot *scopepolicy.Snapshot
}

func (s *Store) assembleContextPacket(a *selectionEventAccess, tx *leaseTransaction, principal string, entry contextpolicy.Entry, profile retrieval.ContextProfile) (contextPacketAssembly, error) {
	selector := entry.AuthoritySelector()
	var err error
	p := retrieval.ContextPacket{Version: retrieval.ContextPacketVersion, Profile: profile, AsOf: time.Now().UTC(),
		Sections: []retrieval.ContextPacketSection{}, Items: []retrieval.ContextPacketItem{}, Missing: []string{}, Coverage: "covered"}
	p.Checkpoint, _, err = stateCheckpoint(a.ctx, tx.tx)
	if err != nil {
		return contextPacketAssembly{}, err
	}
	items := map[string]int{}
	metadata := []knowledgeMetadata{}
	hydrations := []func(context.Context, *retrieval.ContextPacketItem) error{}
	var graphSnapshot *scopepolicy.Snapshot
	for _, section := range profile.Sections {
		out := retrieval.ContextPacketSection{ID: section.ID, Category: section.Category, Required: section.Required, Availability: "unknown", ItemIDs: []string{}}
		if section.Graph != nil {
			snapshot, _, err := s.authorizationSnapshot(a.ctx, tx.tx)
			if err != nil {
				return contextPacketAssembly{}, err
			}
			decision, err := resolvePacketAuthority(a.ctx, snapshot, principal, &selector, "graph_expand", p.AsOf)
			if err != nil {
				return contextPacketAssembly{}, err
			}
			graphAccess := &authorizedAccess{store: s, decision: decision, snapshot: snapshot}
			if err = a.merge(tx.tx, knowledgeAccess{expires: decision.ExpiresAt, decisions: []*authorizedAccess{graphAccess}}); err != nil {
				return contextPacketAssembly{}, err
			}
			graph, err := graphAccess.expandGraphUsing(a.ctx, tx.tx, *section.Graph)
			if err != nil {
				return contextPacketAssembly{}, err
			}
			graphSnapshot = &snapshot
			out.Graph, out.Availability = &graph, "current"
			if graph.Count == 0 || graph.Expansion == nil || !graph.Expansion.Complete {
				out.Availability = "incomplete"
			}
			for _, record := range graph.Records {
				if record.RelationType == "contradicts" {
					out.Availability = "conflicting"
				}
			}
		}
		if section.StateKind != "" {
			entity := profile.TaskID
			if section.StateKind == "project" {
				entity = strings.TrimPrefix(selector.CurrentProject, "project:")
			}
			state, err := readStateView(a.ctx, tx.tx, selector.CurrentProject, section.StateKind, entity, 0, p.AsOf, func() error { return invalidationAccessCurrent(a.ctx, tx.tx, a.access) })
			if err != nil {
				return contextPacketAssembly{}, err
			}
			out.State, out.Availability = &state, state.Availability
		}
		for _, ref := range section.Sources {
			index, found := items[ref.KnowledgeID]
			if !found {
				item, m, hydrate, err := s.contextPacketSource(a, tx, principal, &selector, ref)
				if err != nil {
					return contextPacketAssembly{}, err
				}
				index = len(p.Items)
				items[ref.KnowledgeID] = index
				p.Items = append(p.Items, item)
				metadata = append(metadata, m)
				hydrations = append(hydrations, hydrate)
			}
			out.ItemIDs = append(out.ItemIDs, p.Items[index].ID)
			if out.Availability == "unknown" {
				out.Availability = "current"
			}
			if p.Items[index].Availability != "current" {
				out.Availability = "incomplete"
			}
		}
		if section.Required && out.Availability != "current" {
			p.Missing = append(p.Missing, section.ID)
			p.Coverage = "incomplete"
		}
		p.Sections = append(p.Sections, out)
	}
	return contextPacketAssembly{packet: p, metadata: metadata, hydrations: hydrations, graphSnapshot: graphSnapshot}, nil
}

func (s *Store) contextPacketSource(a *selectionEventAccess, tx *leaseTransaction, principal string, selector *scopepolicy.Selector, ref retrieval.ContextSourceRef) (retrieval.ContextPacketItem, knowledgeMetadata, func(context.Context, *retrieval.ContextPacketItem) error, error) {
	item := retrieval.ContextPacketItem{ID: ref.KnowledgeID, Availability: "current"}
	m, err := loadKnowledgeMetadata(a.ctx, tx.tx, ref.KnowledgeID, ref.Revision)
	if err != nil {
		return item, m, nil, err
	}
	issued, err := s.knowledgeAuthority(a.ctx, tx.tx, principal, selector, m, "get", false)
	if err != nil {
		return item, m, nil, err
	}
	if err = a.merge(tx.tx, issued); err != nil {
		return item, m, nil, err
	}
	// Export only actual GET witnesses, not hidden membership labels.
	members := []string{}
	for _, d := range issued.decisions {
		for _, w := range d.decision.Permissions[m.id].Witnesses {
			members = append(members, w.Scope)
		}
	}
	item.Knowledge = domain.KnowledgeView{Version: 1, KnowledgeID: m.id, Revision: m.revision, Role: domain.RoleKnowledge,
		Status: m.status, Freshness: "current", RecordedAt: time.UnixMicro(m.recorded).UTC(), AcceptedBy: m.acceptedBy,
		Memberships: members, Sources: knowledgeSourceViews(m)}
	// Unknown/stale/unaccepted sources are explicit gaps, never hydrated as
	// current task instructions. Permission failures remain whole-read failures.
	if m.head != m.revision || !knowledgeSourcesCurrent(m) {
		item.Availability, item.Knowledge.Freshness = "stale", "stale"
		return item, m, nil, nil
	}
	if m.status != "accepted" {
		item.Availability = "unaccepted"
		return item, m, nil, nil
	}
	r, err := selectionLineageLoad(a.ctx, tx.tx, ref.OutputID)
	if err != nil {
		return item, m, nil, err
	}
	refs, err := r.validate()
	if err != nil || !contextPacketSelectionBinding(r, m, refs) {
		return item, m, nil, knowledgeNotFound()
	}
	destination := m
	destination.id = r.OutputID
	issued, err = s.knowledgeAuthority(a.ctx, tx.tx, principal, selector, destination, "get", false)
	if err != nil {
		return item, m, nil, err
	}
	if err = a.merge(tx.tx, issued); err != nil {
		return item, m, nil, err
	}
	for _, source := range m.sources {
		_, issued, err = s.invalidationSourceAccess(a.ctx, tx.tx, principal, selector, source.ref)
		if err != nil {
			return item, m, nil, err
		}
		if err = a.merge(tx.tx, issued); err != nil {
			return item, m, nil, err
		}
	}
	receipt := r.receipt(refs)
	item.Selection = &receipt
	if err = representationOriginals(a.ctx, tx.tx, m, ref.Tier == domain.RepresentationLookup); err != nil {
		return item, m, nil, err
	}
	row, found, err := representationLoad(a.ctx, tx.tx, "knowledge_id=? AND revision=? ORDER BY recorded_at DESC,representation_id DESC LIMIT 1", m.id, m.revision)
	if err != nil {
		return item, m, nil, err
	}
	if !found {
		item.Availability = "representation_unavailable"
		return item, m, nil, nil
	}
	binding, err := representationWitnessReferences(a.ctx, tx.tx, row, m, contextPacketSameRoot)
	if err != nil {
		return item, m, nil, err
	}
	hydrate := func(work context.Context, item *retrieval.ContextPacketItem) error {
		if err := a.access.current(work, tx.tx, tx); err != nil {
			return err
		}
		var body domain.RepresentationBody
		if ref.Tier != domain.RepresentationLookup {
			knowledge, _, err := knowledgeLoadBody(work, tx, a.access, m)
			if err != nil {
				return err
			}
			item.Knowledge.Body = &knowledge
			body, err = representationBody(work, tx.tx, row, binding)
			if err != nil {
				return err
			}
		}
		view := representationView(m, binding, body, ref.Tier)
		item.Representation = &view
		return a.access.current(work, tx.tx, tx)
	}
	return item, m, hydrate, nil
}

// Canonical receipt validation proves its recorded lifecycle snapshot separately.
// Retention may change live availability, but not root/version/role identity.
func contextPacketSelectionBinding(r selectionRow, m knowledgeMetadata, refs []domain.KnowledgeEvidenceReference) bool {
	if r.KnowledgeID != m.id || r.Revision != m.revision || r.KnowledgeStatus != m.status || r.BodyHash != m.bodyHash || r.SourcesHash != m.sourcesHash || r.Members != m.members || r.MembersHash != m.membersHash || r.Recorded < m.recorded {
		return false
	}
	current := knowledgeSourceViews(m)
	if len(refs) != len(current) {
		return false
	}
	for i, ref := range refs {
		if !contextPacketSameRoot(ref, current[i]) {
			return false
		}
	}
	return true
}

func contextPacketSameRoot(a, b domain.KnowledgeEvidenceReference) bool {
	return a.AssertionID == b.AssertionID && a.Version == b.Version && a.Role == b.Role && a.EvidenceID == b.EvidenceID && a.EvidenceVer == b.EvidenceVer
}
