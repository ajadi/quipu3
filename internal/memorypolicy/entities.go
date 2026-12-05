package memorypolicy

import (
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const MaxEntityRules = 16
const MaxEntityBindings = 32

func entityText(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && strings.TrimSpace(s) == s && scopepolicy.Text(s)
}

func entityKind(kind string) bool {
	return kind != "relationship" && slices.Contains(domain.Kinds, kind)
}

func validateEntityConfiguration(c Configuration) error {
	if len(c.EntityRules) > MaxEntityRules || len(c.EntityBindings) > MaxEntityBindings {
		return domain.Invalid("entity configuration exceeds its bound")
	}
	properties := map[string]bool{}
	for _, r := range c.EntityRules {
		if !entityText(r.Property, 1024) || properties[r.Property] || !entityKind(r.SubjectKind) || !entityKind(r.ObjectKind) || !scopepolicy.ValidRelationType(r.RelationType) || r.RelationType == "contradicts" || r.RelationType == "supersedes" || !entityText(r.Reason, 512) || len(r.RelatedScopes) > MaxMemberships {
			return domain.Invalid("invalid entity extraction rule")
		}
		properties[r.Property] = true
		scopes := map[string]bool{}
		for _, scope := range r.RelatedScopes {
			if len(scope) > 128 || !scopepolicy.ScopeID(scope) || strings.HasPrefix(scope, "user:") || scope == c.CurrentProject || scopes[scope] {
				return domain.Invalid("invalid entity related scope")
			}
			scopes[scope] = true
		}
	}
	bindings := map[EntityLabel]bool{}
	objects := map[string]bool{}
	for _, b := range c.EntityBindings {
		key := EntityLabel{Label: b.Label, Kind: b.Kind}
		if !entityText(b.Label, 1024) || !entityKind(b.Kind) || domain.ValidateID(b.ID) != nil || b.Revision < 1 || bindings[key] || objects[b.ID] {
			return domain.Invalid("invalid exact entity binding")
		}
		bindings[key], objects[b.ID] = true, true
	}
	return nil
}

// ExtractEntities proposes a bounded graph from an admitted claim. Original
// language, negation and units are not normalized into inferred relationships.
func ExtractEntities(candidate Candidate, c Configuration) (*GraphEffect, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if len(c.EntityRules) == 0 {
		return nil, nil
	}
	g := &GraphEffect{Version: 1, Status: "candidate", Reason: "unsupported_assertion"}
	if candidate.Kind != "fact" {
		g.Reason = "unsupported_candidate_kind"
		return g, nil
	}
	a := retrieval.ParseStructuredAssertion(candidate.Text)
	if a == nil {
		return g, nil
	}
	var rule *EntityRule
	for i := range c.EntityRules {
		if c.EntityRules[i].Property == a.Property {
			rule = &c.EntityRules[i]
			break
		}
	}
	if rule == nil {
		g.Reason = "unconfigured_property"
		return g, nil
	}
	if a.Polarity != "positive" || a.Unit != "" {
		g.Reason = "unsupported_polarity_or_unit"
		return g, nil
	}
	subject := EntityLabel{Label: a.Subject, Kind: rule.SubjectKind}
	object := EntityLabel{Label: a.Value, Kind: rule.ObjectKind}
	if subject == object {
		g.Reason = "ambiguous_entity_identity"
		return g, nil
	}
	// Graph v2 stores microsecond bounds. Refuse lossy conversion instead of
	// silently widening a claim's half-open interval.
	for _, bound := range []*time.Time{a.ValidFrom, a.ValidUntil} {
		if bound != nil && (!bound.Equal(bound.Truncate(time.Microsecond)) || bound.IsZero() || bound.Year() < 1 || bound.Year() > 9999) {
			g.Reason = "unsupported_validity_precision"
			return g, nil
		}
	}
	g.Status, g.Reason = "proposed", rule.Reason
	g.Proposal = &EntityProposal{Property: a.Property, Subject: subject, Object: object, RelationType: rule.RelationType, ValidFrom: a.ValidFrom, ValidUntil: a.ValidUntil}
	return g, nil
}
