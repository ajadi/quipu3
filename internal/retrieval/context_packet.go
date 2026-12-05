package retrieval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const ContextPacketVersion = "context-packet/v2"

const (
	ContextProfileVersion = "context-profile/v1"
	MaxContextSections    = 16
	MaxContextSources     = 32
	MaxContextReferences  = 64
)

// ContextProfile declares a client's task-specific selection. Category names
// describe intended use, never authenticated acceptance or evidence of truth.
// It is a composition input, not persisted revisioned task context (TASK-098).
type ContextProfile struct {
	Version  string           `json:"version"`
	TaskID   string           `json:"task_id"`
	Sections []ContextSection `json:"sections"`
}

type ContextSection struct {
	ID        string                 `json:"id"`
	Category  string                 `json:"category"`
	Required  bool                   `json:"required"`
	StateKind string                 `json:"state_kind,omitempty"`
	Graph     *domain.GraphExpansion `json:"graph,omitempty"`
	Sources   []ContextSourceRef     `json:"sources"`
}

// OutputID names an existing durable single-Knowledge selection receipt. It
// cannot be used as the identity of the entire multi-source Context Packet.
type ContextSourceRef struct {
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
	Tier        string `json:"tier"`
	OutputID    string `json:"output_id"`
}

// ContextPacket is an assembly result. Category coverage describes the declared
// profile, not semantic completeness, consumer execution or independent truth.
type ContextPacket struct {
	Version        string                      `json:"version"`
	Profile        ContextProfile              `json:"profile"`
	Selector       contextpolicy.EntrySelector `json:"selector"`
	Purpose        string                      `json:"purpose"`
	AsOf           time.Time                   `json:"as_of"`
	Checkpoint     int64                       `json:"state_checkpoint"`
	Sections       []ContextPacketSection      `json:"sections"`
	Items          []ContextPacketItem         `json:"items"`
	Coverage       string                      `json:"declared_profile_coverage"`
	Missing        []string                    `json:"uncovered_required_sections"`
	Sufficiency    string                      `json:"semantic_sufficiency"`
	Budget         ContextPacketBudget         `json:"budget"`
	Assembly       ContextAssemblyIdentity     `json:"assembly_identity"`
	WorkingContext *WorkingContextRevision     `json:"working_context,omitempty"`
}

type ContextPacketSection struct {
	ID           string              `json:"id"`
	Category     string              `json:"declared_category"`
	Required     bool                `json:"required"`
	Availability string              `json:"availability"`
	ItemIDs      []string            `json:"item_ids"`
	State        *intake.StateView   `json:"state,omitempty"`
	Graph        *scopepolicy.Result `json:"graph,omitempty"`
}

// Items are populated only after the Store's complete source/receipt proof.
// The pure composition layer never grants visibility or authenticates values.
type ContextPacketItem struct {
	ID             string                            `json:"id"`
	Availability   string                            `json:"availability"`
	Knowledge      domain.KnowledgeView              `json:"knowledge"`
	Representation *domain.RepresentationView        `json:"representation,omitempty"`
	Selection      *domain.KnowledgeSelectionReceipt `json:"selection,omitempty"`
}

type ContextPacketBudget struct {
	Consumer        string `json:"consumer"`
	Counting        string `json:"counting"`
	Limit           int    `json:"limit"`
	SerializedBytes int    `json:"serialized_bytes"`
	Count           int    `json:"count"`
}

// Digest binds the canonical entire packet with only this digest value cleared.
// It is NOT a persisted output ID accepted by AssociateSelectionEvent. Durable
// echo/retelling uses each item's separately verified selection.output_id.
type ContextAssemblyIdentity struct {
	Kind   string `json:"kind"`
	Digest string `json:"sha256"`
}

// EncodeContextPacket is the final complete-envelope accounting boundary.
// TASK-045 can fit an assembly before this call; an oversized assembly is never
// delivered here, and truncation must not silently change declared coverage.
func EncodeContextPacket(entry contextpolicy.Entry, p ContextPacket) ([]byte, error) {
	if err := entry.Validate(); err != nil {
		return nil, err
	}
	expectedVersion := ContextPacketVersion
	if p.WorkingContext != nil {
		expectedVersion = WorkingContextPacketVersion
		if err := p.WorkingContext.Validate(entry.Selector.TaskID); err != nil {
			return nil, err
		}
	}
	if p.Version != expectedVersion || p.Profile.TaskID != entry.Selector.TaskID || p.Profile.TaskID == "" {
		return nil, domain.Invalid("invalid Context Packet identity")
	}
	profile, err := NormalizeContextProfile(entry, p.Profile)
	if err != nil {
		return nil, err
	}
	p.Profile = profile
	p.Selector = entry.Selector
	p.Purpose = entry.ResolvedPurpose()
	p.Sufficiency = "not_established"
	p.Budget = ContextPacketBudget{Consumer: entry.Consumer, Counting: "serialized-utf8-byte-ceiling/v1", Limit: entry.Budget()}
	p.Assembly = ContextAssemblyIdentity{Kind: "ephemeral_assembly", Digest: strings.Repeat("0", sha256.Size*2)}
	var raw []byte
	// Updating the number of serialized bytes can change the number of decimal
	// digits in its own field. Iterate to the actual complete JSON fixed point.
	for range 8 {
		var err error
		raw, err = json.Marshal(p)
		if err != nil {
			return nil, err
		}
		count, err := contextpolicy.CountSerialized(entry.Consumer, raw)
		if err != nil {
			return nil, err
		}
		if p.Budget.SerializedBytes == len(raw) && p.Budget.Count == count {
			if count > entry.Budget() || len(raw) > domain.MaxKnowledgeOutput {
				return nil, domain.Fail("not_available", "complete Context Packet exceeds the declared output budget")
			}
			p.Assembly.Digest = ""
			basis, err := json.Marshal(p)
			if err != nil {
				return nil, err
			}
			digest := sha256.Sum256(basis)
			p.Assembly.Digest = hex.EncodeToString(digest[:])
			return json.Marshal(p)
		}
		p.Budget.SerializedBytes, p.Budget.Count = len(raw), count
	}
	return nil, domain.Fail("not_available", "Context Packet accounting did not converge")
}

func contextSectionID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// NormalizeContextProfile freezes ordering while rejecting ambiguous source
// selection. Repeating an identical source across sections is permitted and
// later deduplicated; conflicting revisions, tiers or output bindings are not.
func NormalizeContextProfile(entry contextpolicy.Entry, p ContextProfile) (ContextProfile, error) {
	if err := entry.Validate(); err != nil {
		return p, err
	}
	if p.Version != ContextProfileVersion || p.TaskID == "" || p.TaskID != entry.Selector.TaskID || len(p.Sections) < 1 || len(p.Sections) > MaxContextSections {
		return p, domain.Invalid("bounded context profile with matching task identity is required")
	}
	p.Sections = slices.Clone(p.Sections)
	sections := make(map[string]bool)
	sources := make(map[string]ContextSourceRef)
	outputs := make(map[string]string)
	refs := 0
	for i := range p.Sections {
		s := &p.Sections[i]
		if !contextSectionID(s.ID) || sections[s.ID] || !slices.Contains([]string{
			"current_state", "goal", "constraints", "decisions", "knowledge", "material_changes", "unresolved", "evidence",
		}, s.Category) {
			return p, domain.Invalid("invalid or duplicate context section definition")
		}
		sections[s.ID] = true
		if s.Graph != nil {
			if s.StateKind != "" || len(s.Sources) != 0 || s.Category != "evidence" && s.Category != "unresolved" && s.Category != "material_changes" {
				return p, domain.Invalid("graph section requires an exclusive evidence selection")
			}
			graph, err := domain.NormalizeGraphExpansion(*s.Graph)
			if err != nil {
				return p, err
			}
			s.Graph = &graph
		}
		if s.StateKind != "" && (s.Category != "current_state" || s.StateKind != "task" && s.StateKind != "project" || len(s.Sources) != 0) {
			return p, domain.Invalid("context State section must select only a typed State projection")
		}
		refs += len(s.Sources)
		if refs > MaxContextReferences {
			return p, domain.Invalid("context profile reference bound exceeded")
		}
		s.Sources = slices.Clone(s.Sources)
		local := make(map[string]bool)
		for _, r := range s.Sources {
			if domain.ValidateID(r.KnowledgeID) != nil || domain.ValidateID(r.OutputID) != nil || r.KnowledgeID == r.OutputID || r.Revision < 1 || r.Revision > domain.MaxKnowledgeRevisions || !slices.Contains([]string{domain.RepresentationSummary, domain.RepresentationDetail, domain.RepresentationLookup}, r.Tier) || local[r.KnowledgeID] {
				return p, domain.Invalid("invalid or duplicate context source reference")
			}
			local[r.KnowledgeID] = true
			if previous, ok := sources[r.KnowledgeID]; ok && previous != r {
				return p, domain.Invalid("conflicting context source revision, tier or output binding")
			}
			if previous, ok := outputs[r.OutputID]; ok && previous != r.KnowledgeID {
				return p, domain.Invalid("context output receipt cannot bind multiple Knowledge identities")
			}
			sources[r.KnowledgeID] = r
			outputs[r.OutputID] = r.KnowledgeID
		}
		if len(sources) > MaxContextSources {
			return p, domain.Invalid("context profile source bound exceeded")
		}
	}
	return p, nil
}
