package scopepolicy

import (
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

var operations = []string{"get", "stats", "search", "history", "relation_read", "graph_expand", "context_packet", "delivery", "candidate", "write", "relation_write", "membership_admin", "promote", "queued_context"}

// Operations returns every grantable operation, in definition order.
func Operations() []string { return slices.Clone(operations) }

func Text(s string) bool {
	return s != "" && len(s) <= 512 && strings.TrimSpace(s) == s && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func ScopeID(s string) bool {
	family, local, ok := strings.Cut(s, ":")
	return ok && Text(local) && !strings.Contains(local, ":") && (family == "user" || family == "project" || family == "domain")
}

func scopeList(xs []string, scopes map[string]bool, required bool) bool {
	if len(xs) > MaxEntries || required && len(xs) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range xs {
		if !ScopeID(x) || !scopes[x] || seen[x] {
			return false
		}
		seen[x] = true
	}
	return true
}

func validGrant(g Grant, scopes map[string]bool, bindings map[string]Binding) bool {
	return Text(g.ID) && bindings[g.Principal].Principal != "" && scopes[g.Scope] &&
		slices.Contains(operations, g.Operation) && g.PolicyVersion == Version && g.Revision > 0 &&
		!g.IssuedAt.IsZero() && g.ExpiresAt.After(g.IssuedAt)
}

// Validate rejects malformed authority as a whole; it never silently ignores a deny.
func (c Configuration) Validate(scopes map[string]bool) error {
	bad := func() error { return domain.Invalid("invalid authoritative policy configuration") }
	if c.Version != Version || c.Bindings == nil || c.Grants == nil || c.Denies == nil || c.Promotions == nil ||
		len(c.Bindings)+len(c.Grants)+len(c.Denies)+len(c.Promotions) > MaxEntries {
		return bad()
	}
	for s, present := range scopes {
		if !present || !ScopeID(s) {
			return bad()
		}
	}
	bindings := map[string]Binding{}
	for _, b := range c.Bindings {
		if !Text(b.Principal) || b.Revision < 1 || bindings[b.Principal].Principal != "" {
			return bad()
		}
		if b.Resolution == "bound" {
			if !scopes[b.UserScope] || !strings.HasPrefix(b.UserScope, "user:") {
				return bad()
			}
		} else if b.Resolution != "ambiguous" || b.UserScope != "" {
			return bad()
		}
		bindings[b.Principal] = b
	}
	ids := map[string]bool{}
	grants := map[string]Grant{}
	for _, g := range c.Grants {
		if !validGrant(g, scopes, bindings) || ids[g.ID] {
			return bad()
		}
		ids[g.ID] = true
		grants[g.ID] = g
	}
	for _, d := range c.Denies {
		if !Text(d.ID) || ids[d.ID] || d.Revision < 1 || !Text(d.Subject) ||
			d.Principal != "" && bindings[d.Principal].Principal == "" ||
			d.Operation != "" && !slices.Contains(operations, d.Operation) {
			return bad()
		}
		switch d.Kind {
		case "identity":
			if !scopes[d.Subject] || !strings.HasPrefix(d.Subject, "user:") {
				return bad()
			}
		case "principal":
			if bindings[d.Subject].Principal == "" {
				return bad()
			}
		case "object":
			if domain.ValidateID(d.Subject) != nil {
				return bad()
			}
		case "operation":
			if !slices.Contains(operations, d.Subject) {
				return bad()
			}
		case "membership":
			if !scopes[d.Subject] {
				return bad()
			}
		default:
			return bad()
		}
		ids[d.ID] = true
	}
	for _, p := range c.Promotions {
		if !validGrant(p.Grant, scopes, bindings) || ids[p.ID] || domain.ValidateID(p.ObjectID) != nil ||
			!Text(p.Actor) || bindings[p.Actor].Principal == "" || !Text(p.Evidence) || !Text(p.ReleaseSurface) ||
			!scopeList(p.EligibleSources, scopes, true) || !scopeList(p.Destinations, scopes, true) ||
			!slices.Contains(p.Destinations, p.Scope) || len(p.SourceGrants) == 0 || len(p.SourceGrants) > MaxEntries {
			return bad()
		}
		fingerprint, err := hex.DecodeString(p.SourceFingerprint)
		if err != nil || len(fingerprint) != 32 {
			return bad()
		}
		refs := map[string]bool{}
		covered := map[string]bool{}
		for _, ref := range p.SourceGrants {
			g, ok := grants[ref.ID]
			if !ok || refs[ref.ID] || ref.Revision < 1 || g.Principal != p.Actor ||
				g.Operation != "get" || !slices.Contains(p.EligibleSources, g.Scope) {
				return bad()
			}
			refs[ref.ID] = true
			covered[g.Scope] = true
		}
		for _, s := range p.EligibleSources {
			if !covered[s] {
				return bad()
			}
		}
		ids[p.ID] = true
	}
	return nil
}

func (g Guard) Validate(scopes map[string]bool) error {
	if !slices.Contains([]string{"available", "receipt", "unavailable", "erased"}, g.EvidenceState) ||
		len(g.Endpoints) != 0 && len(g.Endpoints) != 2 || len(g.Sources) > 256 ||
		!scopeList(g.Restrictions, scopes, false) {
		return domain.Invalid("invalid object disclosure guard")
	}
	if g.RelationType != "" && (!ValidRelationType(g.RelationType) || len(g.Endpoints) != 2) {
		return domain.Invalid("invalid relation type")
	}
	for _, id := range g.Endpoints {
		if domain.ValidateID(id) != nil {
			return domain.Invalid("invalid relation endpoint")
		}
	}
	seen := map[string]bool{}
	for _, source := range g.Sources {
		if domain.ValidateID(source.ID) != nil || source.Revision < 1 || seen[source.ID] || !ValidSourceRole(source.Role) {
			return domain.Invalid("invalid source restriction")
		}
		seen[source.ID] = true
	}
	if len(g.Sources) > 0 && len(g.Restrictions) == 0 {
		return domain.Invalid("source restrictions are required")
	}
	return nil
}
