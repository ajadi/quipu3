package retrieval

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

const ContextInsufficiencyVersion = "context-insufficient/v1"

// ContextInsufficiency carries no evidence or output receipt. Consumers must
// negotiate on version before interpreting it as an executable continuation.
type ContextInsufficiency struct {
	Version        string                  `json:"version"`
	TaskID         string                  `json:"task_id"`
	Omitted        []ContextOmission       `json:"omitted_sections"`
	Missing        []string                `json:"uncovered_required_sections"`
	Sufficiency    string                  `json:"semantic_sufficiency"`
	Budget         ContextPacketBudget     `json:"budget"`
	WorkingContext *WorkingContextRevision `json:"working_context,omitempty"`
}

type ContextOmission struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Required bool   `json:"required"`
}

// FitContextPacket preserves evidence verbatim or omits its entire section.
// Input profile order is the only priority: optional sections are removed
// before required sections, from last to first. It neither reasons about facts
// nor builds a new representation/selection receipt.
func FitContextPacket(entry contextpolicy.Entry, p ContextPacket) ([]byte, error) {
	profile, err := NormalizeContextProfile(entry, p.Profile)
	if err != nil {
		return nil, err
	}
	if len(p.Sections) != len(profile.Sections) {
		return nil, domain.Invalid("Context Packet sections do not match declared profile")
	}
	p.Profile = profile
	p.Sections = slices.Clone(p.Sections)
	p.Items = slices.Clone(p.Items)
	p.Missing = []string{}
	p.Coverage = "covered"
	for i, section := range p.Sections {
		declared := profile.Sections[i]
		if section.ID != declared.ID || section.Category != declared.Category || section.Required != declared.Required {
			return nil, domain.Invalid("Context Packet section identity does not match declared profile")
		}
		if section.Required && section.Availability != "current" {
			p.Missing = append(p.Missing, section.ID)
			p.Coverage = "incomplete"
		}
	}
	try := func() ([]byte, error) { return EncodeContextPacket(entry, p) }
	raw, err := try()
	if !contextBudgetExceeded(err) {
		return raw, err
	}
	for _, required := range []bool{false, true} {
		for i := len(p.Sections) - 1; i >= 0; i-- {
			s := &p.Sections[i]
			if s.Required != required {
				continue
			}
			s.Availability, s.ItemIDs, s.State, s.Graph = "budget_omitted", []string{}, nil, nil
			if s.Required && !slices.Contains(p.Missing, s.ID) {
				p.Missing = append(p.Missing, s.ID)
				p.Coverage = "incomplete"
			}
			used := make(map[string]bool)
			for _, section := range p.Sections {
				for _, id := range section.ItemIDs {
					used[id] = true
				}
			}
			// Allocate rather than compacting caller-owned slice storage.
			items := make([]ContextPacketItem, 0, len(p.Items))
			for _, item := range p.Items {
				if used[item.ID] {
					items = append(items, item)
				}
			}
			p.Items = items
			raw, err = try()
			if !contextBudgetExceeded(err) {
				return raw, err
			}
		}
	}
	n := ContextInsufficiency{Version: ContextInsufficiencyVersion, TaskID: profile.TaskID,
		Omitted: []ContextOmission{}, Missing: []string{}, Sufficiency: "not_established",
		Budget: ContextPacketBudget{Consumer: entry.Consumer, Counting: "serialized-utf8-byte-ceiling/v1", Limit: entry.Budget()}}
	if p.WorkingContext != nil {
		n.Version = WorkingContextInsufficiencyVersion
		n.WorkingContext = p.WorkingContext
	}
	for _, section := range profile.Sections {
		n.Omitted = append(n.Omitted, ContextOmission{section.ID, section.Category, section.Required})
		if section.Required {
			n.Missing = append(n.Missing, section.ID)
		}
	}
	for range 8 {
		raw, err = json.Marshal(n)
		if err != nil {
			return nil, err
		}
		count, err := contextpolicy.CountSerialized(entry.Consumer, raw)
		if err != nil {
			return nil, err
		}
		if n.Budget.SerializedBytes == len(raw) && n.Budget.Count == count {
			if count > entry.Budget() || len(raw) > domain.MaxKnowledgeOutput {
				return nil, domain.Fail("not_available", "Context Packet insufficiency notice exceeds the declared output budget")
			}
			return raw, nil
		}
		n.Budget.SerializedBytes, n.Budget.Count = len(raw), count
	}
	return nil, domain.Fail("not_available", "Context Packet insufficiency accounting did not converge")
}

func contextBudgetExceeded(err error) bool {
	var failure *domain.Error
	return errors.As(err, &failure) && failure.Code == "not_available" && failure.Message == "complete Context Packet exceeds the declared output budget"
}
