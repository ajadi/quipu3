package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Only this explicit allowlist is serialized as a durable recipe. Entry.Text,
// generated packets, hydrated content and transient output budgets cannot enter
// the recipe or an idempotency command by embedding the publication request.
type workingContextRecipe struct {
	Version string                    `json:"version"`
	Entry   workingContextRecipeEntry `json:"entry"`
	Profile retrieval.ContextProfile  `json:"profile"`
}

type workingContextRecipeEntry struct {
	Project       string   `json:"project"`
	RelatedScopes []string `json:"related_scopes"`
	SessionID     string   `json:"session_id,omitempty"`
	Purpose       string   `json:"purpose"`
}

func workingContextRecipeFor(command retrieval.WorkingContextCommand) (workingContextRecipe, []byte, error) {
	command, err := retrieval.NormalizeWorkingContextCommand(command)
	if err != nil {
		return workingContextRecipe{}, nil, err
	}
	r := workingContextRecipe{retrieval.WorkingContextVersion, workingContextRecipeEntry{
		command.Entry.Selector.CurrentProject, command.Entry.Selector.RelatedScopes, command.Entry.Selector.SessionID, "task",
	}, command.Profile}
	raw, err := json.Marshal(r)
	if err == nil && len(raw) > 16<<10 {
		err = domain.Fail("not_available", "working context recipe exceeds configured storage bound")
	}
	return r, raw, err
}

func (r workingContextRecipe) entry() contextpolicy.Entry {
	return contextpolicy.Entry{Operation: contextpolicy.EntryOperation, Consumer: contextpolicy.ByteBPEConsumer, Purpose: r.Entry.Purpose,
		Selector: contextpolicy.EntrySelector{CurrentProject: r.Entry.Project, RelatedScopes: slices.Clone(r.Entry.RelatedScopes), TaskID: r.Profile.TaskID, SessionID: r.Entry.SessionID}}
}

func workingContextDecodeRecipe(raw string) (workingContextRecipe, error) {
	var r workingContextRecipe
	if len(raw) > 16<<10 || selectionEventDecode(raw, &r) != nil || r.Version != retrieval.WorkingContextVersion {
		return r, knowledgeNotFound()
	}
	// Re-normalization rejects alternate scope/profile encodings even when JSON
	// is otherwise canonical. Scrub markers and unknown versions fail closed.
	command := retrieval.WorkingContextCommand{Version: r.Version, CommandID: "00000000-0000-4000-8000-000000000001", ContextID: "00000000-0000-4000-8000-000000000002", Entry: r.entry(), Profile: r.Profile}
	_, canonical, err := workingContextRecipeFor(command)
	if err != nil || string(canonical) != raw {
		return r, knowledgeNotFound()
	}
	return r, nil
}

// Every declared scope must permit both reading and writing. A valid revision
// token alone is neither membership evidence nor a permission grant.
func (s *Store) workingContextWriteAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector) (scopepolicy.Snapshot, knowledgeAccess, []string, error) {
	snapshot, access, err := s.selectedReadAuthority(ctx, tx, principal, selector)
	if err != nil {
		return snapshot, access, nil, err
	}
	members := append([]string{selector.CurrentProject}, selector.RelatedScopes...)
	slices.Sort(members)
	members = slices.Compact(members)
	decision, err := snapshot.Resolve(principal, selector, "write", time.Now().UTC())
	if err == nil {
		err = decision.InitialMemberships(members)
	}
	if err != nil {
		return snapshot, access, nil, err
	}
	access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
	if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
		access.expires = decision.ExpiresAt
	}
	return snapshot, access, members, nil
}

// Preparation does not admit or persist a candidate. The eventual writer must
// reserve whole-history erasure capacity, apply WritePolicy and perform CAS in
// this same transaction before it can commit the recipe.
type workingContextPrepared struct {
	recipe       workingContextRecipe
	raw          []byte
	members      []string
	snapshot     scopepolicy.Snapshot
	assembly     contextPacketAssembly
	dependencies string
}

func (s *Store) prepareWorkingContext(a *selectionEventAccess, tx *leaseTransaction, principal string, command retrieval.WorkingContextCommand) (workingContextPrepared, error) {
	prepared, err := s.authorizeWorkingContext(a, tx, principal, command)
	if err != nil {
		return prepared, err
	}
	return s.assembleWorkingContext(a, tx, principal, prepared)
}

func (s *Store) authorizeWorkingContext(a *selectionEventAccess, tx *leaseTransaction, principal string, command retrieval.WorkingContextCommand) (workingContextPrepared, error) {
	var prepared workingContextPrepared
	recipe, raw, err := workingContextRecipeFor(command)
	if err != nil {
		return prepared, err
	}
	entry := recipe.entry()
	selector := entry.AuthoritySelector()
	snapshot, access, members, err := s.workingContextWriteAuthority(a.ctx, tx.tx, principal, &selector)
	if err != nil {
		return prepared, err
	}
	if err = a.merge(tx.tx, access); err != nil {
		return prepared, err
	}
	return workingContextPrepared{recipe: recipe, raw: raw, members: members, snapshot: snapshot}, nil
}

func (s *Store) assembleWorkingContext(a *selectionEventAccess, tx *leaseTransaction, principal string, prepared workingContextPrepared) (workingContextPrepared, error) {
	recipe, snapshot := prepared.recipe, prepared.snapshot
	entry := recipe.entry()
	assembly, err := s.assembleContextPacket(a, tx, principal, entry, recipe.Profile)
	if err != nil {
		return prepared, err
	}
	if assembly.graphSnapshot != nil {
		snapshot = *assembly.graphSnapshot
	}
	digest, err := workingContextDependencyDigest(assembly, snapshot)
	if err != nil {
		return prepared, err
	}
	if err = invalidationAccessCurrent(a.ctx, tx.tx, a.access); err != nil {
		return prepared, err
	}
	prepared.snapshot, prepared.assembly, prepared.dependencies = snapshot, assembly, digest
	return prepared, nil
}

// This is an in-memory binding, not a durable payload or an erasure closure.
// Bind current heads and live lifecycle receipts explicitly: the frozen
// derivation hash intentionally excludes those, and encoding private metadata
// structs would silently produce {}. Transient AsOf, hydration and budgets do
// not participate; State availability and authorized graph endpoints do.
func workingContextDependencyDigest(assembly contextPacketAssembly, snapshot scopepolicy.Snapshot) (string, error) {
	type graphRecordProof struct {
		ID           string                 `json:"id"`
		Revision     int64                  `json:"revision"`
		Graph        *scopepolicy.GraphView `json:"graph,omitempty"`
		Path         *domain.GraphPath      `json:"path,omitempty"`
		Endpoints    []string               `json:"endpoints,omitempty"`
		RelationType string                 `json:"relation_type,omitempty"`
		Provenance   string                 `json:"provenance"`
		BasisState   string                 `json:"basis_state,omitempty"`
	}
	type graphProof struct {
		Expansion    *domain.GraphExpansionReport `json:"expansion,omitempty"`
		ProposalOnly bool                         `json:"proposal_only"`
		Records      []graphRecordProof           `json:"records"`
		Count        int                          `json:"count"`
	}
	type sectionProof struct {
		ID           string            `json:"id"`
		Availability string            `json:"availability"`
		State        *intake.StateView `json:"state,omitempty"`
		Graph        *graphProof       `json:"graph,omitempty"`
	}
	type sourceProof struct {
		Reference domain.KnowledgeEvidenceReference `json:"reference"`
		Head      int                               `json:"head"`
		Withdrawn bool                              `json:"withdrawn,omitempty"`
	}
	type knowledgeProof struct {
		ID           string        `json:"id"`
		Revision     int           `json:"revision"`
		Head         int           `json:"head"`
		BodyHash     string        `json:"body_hash"`
		SourcesHash  string        `json:"sources_hash"`
		MembersHash  string        `json:"members_hash"`
		Status       string        `json:"status"`
		LineageStale bool          `json:"lineage_stale"`
		Sources      []sourceProof `json:"sources"`
		Withdrawn    bool          `json:"withdrawn,omitempty"`
	}
	proofs := []knowledgeProof{}
	for _, metadata := range assembly.metadata {
		for _, m := range append([]knowledgeMetadata{metadata}, metadata.ancestors...) {
			refs := knowledgeSourceViews(m)
			sources := make([]sourceProof, 0, len(refs))
			for i, ref := range refs {
				sources = append(sources, sourceProof{ref, m.sources[i].current, m.sources[i].withdrawn})
			}
			proofs = append(proofs, knowledgeProof{m.id, m.revision, m.head, m.bodyHash, m.sourcesHash, m.membersHash, m.status, m.lineageStale, sources, m.withdrawn})
		}
	}
	objects := map[string]scopepolicy.Object{}
	sections := []sectionProof{}
	for _, section := range assembly.packet.Sections {
		proof := sectionProof{ID: section.ID, Availability: section.Availability, State: section.State}
		if section.Graph == nil {
			sections = append(sections, proof)
			continue
		}
		graph := section.Graph
		proof.Graph = &graphProof{Expansion: graph.Expansion, ProposalOnly: graph.ProposalOnly, Count: graph.Count, Records: []graphRecordProof{}}
		for _, record := range section.Graph.Records {
			proof.Graph.Records = append(proof.Graph.Records, graphRecordProof{record.Atom.ID, record.Atom.Revision, record.Graph, record.GraphPath, record.Endpoints, record.RelationType, record.ProvenanceState, record.BasisState})
			ids := append([]string{record.Atom.ID}, record.Endpoints...)
			for _, id := range ids {
				object, found := snapshot.Objects[id]
				if !found || object.Revision < 1 || id == record.Atom.ID && object.Revision != record.Atom.Revision {
					return "", knowledgeNotFound()
				}
				objects[id] = object
			}
		}
		sections = append(sections, proof)
	}
	raw, err := json.Marshal(struct {
		Version   string                        `json:"version"`
		Sections  []sectionProof                `json:"sections"`
		Items     []retrieval.ContextPacketItem `json:"items"`
		Knowledge []knowledgeProof              `json:"knowledge"`
		Graph     map[string]scopepolicy.Object `json:"graph"`
	}{"working-context-dependencies/v1", sections, assembly.packet.Items, proofs, objects})
	if err != nil {
		return "", err
	}
	return knowledgeHash(raw), nil
}
