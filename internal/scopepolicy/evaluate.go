package scopepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

func hash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func active(g Grant, now time.Time) bool {
	return g.Active && !now.Before(g.IssuedAt) && now.Before(g.ExpiresAt)
}

func (s Snapshot) validate() error {
	if domain.ValidateID(s.CoreID) != nil || s.Epoch < 1 || s.Scopes == nil || s.Objects == nil ||
		len(s.Objects) > MaxEntries {
		return domain.Fail("policy_unavailable", "invalid policy snapshot")
	}
	if err := s.Policy.Validate(s.Scopes); err != nil {
		return err
	}
	for key, o := range s.Objects {
		if key != o.ID || domain.ValidateID(o.ID) != nil || o.Revision < 1 || len(o.Memberships) > MaxEntries {
			return domain.Fail("policy_unavailable", "invalid object policy metadata")
		}
		seen := map[string]bool{}
		for _, m := range o.Memberships {
			if !s.Scopes[m.Scope] || m.Revision < 1 || seen[m.Scope] {
				return domain.Fail("policy_unavailable", "invalid membership metadata")
			}
			seen[m.Scope] = true
		}
		if err := o.Guard.Validate(s.Scopes); err != nil {
			return err
		}
	}
	return nil
}

func (s Snapshot) Resolve(principal string, selector *Selector, operation string, now time.Time) (Decision, error) {
	return s.resolve(principal, selector, operation, now, false)
}

// ResolveProjectOnly restricts every permission witness, including recursive
// sources and endpoints, to the explicit project. Identity denies still use the
// authoritative user binding. It does not authenticate or validate a client grant.
func (s Snapshot) ResolveProjectOnly(principal string, selector *Selector, operation string, now time.Time) (Decision, error) {
	if selector == nil || len(selector.RelatedScopes) != 0 {
		return Decision{}, domain.Invalid("client reads require one project")
	}
	return s.resolve(principal, selector, operation, now, true)
}

func (s Snapshot) resolve(principal string, selector *Selector, operation string, now time.Time, projectOnly bool) (Decision, error) {
	var zero Decision
	if err := s.validate(); err != nil {
		return zero, err
	}
	if !Text(principal) || selector == nil || !slices.Contains(operations, operation) || now.IsZero() ||
		!strings.HasPrefix(selector.CurrentProject, "project:") || !s.Scopes[selector.CurrentProject] ||
		!Text(selector.Consumer) || selector.TaskID != "" && !Text(selector.TaskID) ||
		selector.SessionID != "" && !Text(selector.SessionID) || !scopeList(selector.RelatedScopes, s.Scopes, false) {
		return zero, domain.Invalid("authenticated identity and explicit selector are required")
	}
	var binding Binding
	for _, b := range s.Policy.Bindings {
		if b.Principal == principal {
			binding = b
		}
	}
	if binding.Resolution != "bound" {
		return zero, domain.Invalid("identity is missing, unknown or ambiguous")
	}
	selected := map[string]bool{binding.UserScope: true, selector.CurrentProject: true}
	if projectOnly {
		delete(selected, binding.UserScope)
	}
	for _, scope := range selector.RelatedScopes {
		if strings.HasPrefix(scope, "user:") || selected[scope] {
			return zero, domain.Invalid("invalid related scope relationship")
		}
		selected[scope] = true
	}
	canonical := *selector
	canonical.RelatedScopes = slices.Clone(selector.RelatedScopes)
	sort.Strings(canonical.RelatedScopes)
	d := Decision{CoreID: s.CoreID, Principal: principal, UserScope: binding.UserScope, Operation: operation,
		Consumer: selector.Consumer, Epoch: s.Epoch, IssuedAt: now, ExpiresAt: now.Add(MaxLease), Selected: selected,
		Grants: map[string]Grant{}, Permissions: map[string]Permission{},
		Fingerprint: hash(struct {
			Version, Core, Principal, User, Operation string
			Selector                                  Selector
		}{Version, s.CoreID, principal, binding.UserScope, operation, canonical})}
	if projectOnly {
		d.Fingerprint = hash(struct{ Profile, Base string }{"client-project-only/v1", d.Fingerprint})
	}
	for _, g := range s.Policy.Grants {
		if g.Principal != principal || g.Operation != operation || !selected[g.Scope] || !active(g, now) ||
			s.denied(principal, binding.UserScope, operation, "", g.Scope) {
			continue
		}
		if g.ExpiresAt.Before(d.ExpiresAt) {
			d.ExpiresAt = g.ExpiresAt
		}
		if old, ok := d.Grants[g.Scope]; !ok || g.ID < old.ID {
			d.Grants[g.Scope] = g
		}
	}
	e := evaluator{snapshot: s, decision: &d, visiting: map[string]bool{}, done: map[evaluationKey]bool{}}
	ids := make([]string, 0, len(s.Objects))
	for id := range s.Objects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if !e.permit(id, 0) {
			delete(d.Permissions, id)
		}
	}
	return d, nil
}

func (s Snapshot) denied(principal, user, operation, id, membership string) bool {
	for _, deny := range s.Policy.Denies {
		if !deny.Active || deny.Principal != "" && deny.Principal != principal || deny.Operation != "" && deny.Operation != operation {
			continue
		}
		switch deny.Kind {
		case "identity":
			if deny.Subject == user {
				return true
			}
		case "principal":
			if deny.Subject == principal {
				return true
			}
		case "operation":
			if deny.Subject == operation {
				return true
			}
		case "object":
			if deny.Subject == id {
				return true
			}
		case "membership":
			if membership != "" && deny.Subject == membership {
				return true
			}
		}
	}
	return false
}

func (s Snapshot) AbsoluteDenied(d Decision, id string) bool {
	return s.denied(d.Principal, d.UserScope, d.Operation, id, "")
}

type evaluator struct {
	snapshot Snapshot
	decision *Decision
	visiting map[string]bool
	done     map[evaluationKey]bool
}

type evaluationKey struct {
	id    string
	depth int
}

func (e *evaluator) denied(id, scope string) bool {
	d := e.decision
	return e.snapshot.denied(d.Principal, d.UserScope, d.Operation, id, scope)
}

func (e *evaluator) permit(id string, depth int) (allowed bool) {
	d := e.decision
	if depth > 32 || e.visiting[id] {
		return false
	}
	key := evaluationKey{id, depth}
	if result, cached := e.done[key]; cached {
		return result
	}
	o, exists := e.snapshot.Objects[id]
	if !exists || o.Guard.EvidenceState == "erased" || e.denied(id, "") {
		return false
	}
	e.visiting[id] = true
	defer func() { delete(e.visiting, id); e.done[key] = allowed }()
	permission := Permission{Witnesses: []Witness{}, ProvenanceState: o.Guard.EvidenceState}
	for _, m := range o.Memberships {
		if g, ok := d.Grants[m.Scope]; ok && !e.denied(id, m.Scope) {
			permission.Witnesses = append(permission.Witnesses, Witness{m.Scope, m.Revision, g.ID, g.Revision})
		}
	}
	// Relation endpoints are never waived by a promotion.
	for _, endpoint := range o.Guard.Endpoints {
		if !e.permit(endpoint, depth+1) {
			return false
		}
	}
	sourcesVisible := true
	for _, source := range o.Guard.Sources {
		so, ok := e.snapshot.Objects[source.ID]
		if !ok || so.Revision != source.Revision || so.Guard.EvidenceState == "erased" || e.denied(source.ID, "") {
			return false
		}
		if !e.permit(source.ID, depth+1) {
			sourcesVisible = false
		}
		// Membership/guard mutations need not change the atom's content revision.
		// Recompute current transitive restrictions instead of trusting only the
		// retained creation-time restriction set, even for a promoted source.
		restrictions, err := e.snapshot.ContributingRestrictions(source.ID)
		if err != nil {
			return false
		}
		for _, scope := range restrictions {
			if _, ok := d.Grants[scope]; !ok || e.denied(source.ID, scope) {
				sourcesVisible = false
			}
		}
	}
	for _, scope := range o.Guard.Restrictions {
		if _, ok := d.Grants[scope]; !ok || e.denied(id, scope) {
			sourcesVisible = false
		}
	}
	// Explicit promotion is always evaluated on promote; a retained destination
	// membership must never authorize a subsequent release by itself.
	if !sourcesVisible || d.Operation == "promote" || len(permission.Witnesses) == 0 && len(o.Guard.Sources) > 0 {
		promotion, ok := e.promotion(o)
		if !ok {
			return false
		}
		permission.Witnesses = []Witness{}
		for _, m := range o.Memberships {
			if d.Selected[m.Scope] && slices.Contains(promotion.Destinations, m.Scope) && !e.denied(id, m.Scope) {
				permission.Witnesses = append(permission.Witnesses, Witness{m.Scope, m.Revision, promotion.ID, promotion.Revision})
			}
		}
		permission.ProvenanceState = "restricted_provenance"
		if promotion.ExpiresAt.Before(d.ExpiresAt) {
			d.ExpiresAt = promotion.ExpiresAt
		}
		for _, ref := range promotion.SourceGrants {
			for _, grant := range e.snapshot.Policy.Grants {
				if grant.ID == ref.ID && grant.ExpiresAt.Before(d.ExpiresAt) {
					d.ExpiresAt = grant.ExpiresAt
				}
			}
		}
	}
	if len(permission.Witnesses) == 0 {
		return false
	}
	sort.Slice(permission.Witnesses, func(i, j int) bool { return permission.Witnesses[i].Scope < permission.Witnesses[j].Scope })
	d.Permissions[id] = permission
	return true
}

// SourceFingerprint includes the entire bounded source/endpoint dependency graph.
// Unknown, erased, changed, cyclic or excessively deep evidence fails closed.
func (s Snapshot) SourceFingerprint(id string) (string, error) {
	objects, err := s.sourceClosure(id)
	if err != nil {
		return "", err
	}
	return hash(objects), nil
}

// ContributingRestrictions includes every current contributing membership and
// retained restriction. Ordinary base reads still use membership OR; this set
// is used only when an object contributes evidence to a derived result.
func (s Snapshot) ContributingRestrictions(id string) ([]string, error) {
	objects, err := s.sourceClosure(id)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, object := range objects {
		for _, m := range object.Memberships {
			set[m.Scope] = true
		}
		for _, scope := range object.Guard.Restrictions {
			set[scope] = true
		}
	}
	scopes := make([]string, 0, len(set))
	for scope := range set {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	return scopes, nil
}

func (s Snapshot) sourceClosure(id string) (map[string]Object, error) {
	return s.sourceClosures([]string{id}, 0, 256)
}

func (e *evaluator) promotion(o Object) (Promotion, bool) {
	d := e.decision
	fingerprint, err := e.snapshot.SourceFingerprint(o.ID)
	if err != nil {
		return Promotion{}, false
	}
	for _, p := range e.snapshot.Policy.Promotions {
		if p.ObjectID != o.ID || p.Principal != d.Principal || p.Operation != d.Operation ||
			p.ReleaseSurface != d.Consumer || !active(p.Grant, d.IssuedAt) || p.SourceFingerprint != fingerprint {
			continue
		}
		restrictions := map[string]bool{}
		for _, scope := range o.Guard.Restrictions {
			restrictions[scope] = true
		}
		for _, source := range o.Guard.Sources {
			current, err := e.snapshot.ContributingRestrictions(source.ID)
			if err != nil {
				return Promotion{}, false
			}
			for _, scope := range current {
				restrictions[scope] = true
			}
		}
		want := make([]string, 0, len(restrictions))
		for scope := range restrictions {
			want = append(want, scope)
		}
		sort.Strings(want)
		got := slices.Clone(p.EligibleSources)
		sort.Strings(got)
		if !slices.Equal(want, got) {
			continue
		}
		valid := true
		var actorUser string
		for _, b := range e.snapshot.Policy.Bindings {
			if b.Principal == p.Actor && b.Resolution == "bound" {
				actorUser = b.UserScope
			}
		}
		if actorUser == "" {
			continue
		}
		for _, ref := range p.SourceGrants {
			found := false
			for _, g := range e.snapshot.Policy.Grants {
				if g.ID == ref.ID && g.Revision == ref.Revision && active(g, d.IssuedAt) &&
					!e.snapshot.denied(p.Actor, actorUser, "get", o.ID, g.Scope) {
					found = true
				}
			}
			if !found {
				valid = false
			}
		}
		// Inspect every dependency for absolute denies, including hidden ancestors.
		seen := map[string]bool{}
		var safe func(string) bool
		safe = func(id string) bool {
			if seen[id] {
				return true
			}
			seen[id] = true
			if e.denied(id, "") || e.snapshot.denied(p.Actor, actorUser, "get", id, "") {
				return false
			}
			object := e.snapshot.Objects[id]
			for _, source := range object.Guard.Sources {
				if !safe(source.ID) {
					return false
				}
			}
			for _, endpoint := range object.Guard.Endpoints {
				if !safe(endpoint) {
					return false
				}
			}
			return true
		}
		if valid && safe(o.ID) {
			return p, true
		}
	}
	return Promotion{}, false
}

func (d Decision) InitialMemberships(scopes []string) error {
	if d.Operation != "write" && d.Operation != "relation_write" || len(scopes) == 0 || len(scopes) > MaxEntries {
		return domain.Fail("policy_rejected", "explicit write memberships are required")
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if _, ok := d.Grants[scope]; !ok || !d.Selected[scope] || seen[scope] {
			return domain.Fail("policy_rejected", "all memberships require write authority")
		}
		seen[scope] = true
	}
	return nil
}

// ValidatePromotion validates an owner-issued release against authoritative
// source metadata. The persisted destination set is exact, not a wildcard.
func (s Snapshot) ValidatePromotion(p Promotion, now time.Time) error {
	s.Policy.Promotions = []Promotion{p}
	if err := s.validate(); err != nil {
		return err
	}
	o, ok := s.Objects[p.ObjectID]
	if !ok || len(o.Guard.Sources) == 0 {
		return domain.Fail("policy_rejected", "promotion requires retained source evidence")
	}
	destinations := make([]string, 0, len(o.Memberships))
	for _, m := range o.Memberships {
		destinations = append(destinations, m.Scope)
	}
	sort.Strings(destinations)
	exact := slices.Clone(p.Destinations)
	sort.Strings(exact)
	if !slices.Equal(destinations, exact) {
		return domain.Fail("policy_rejected", "promotion destinations must match current restrictions")
	}
	var user string
	for _, b := range s.Policy.Bindings {
		if b.Principal == p.Principal && b.Resolution == "bound" {
			user = b.UserScope
		}
	}
	d := Decision{Principal: p.Principal, UserScope: user, Operation: p.Operation, Consumer: p.ReleaseSurface, IssuedAt: now}
	s.Policy.Promotions = []Promotion{p}
	e := evaluator{snapshot: s, decision: &d}
	if _, ok := e.promotion(o); !ok {
		return domain.Fail("policy_rejected", "promotion evidence is not currently authorized")
	}
	return nil
}
