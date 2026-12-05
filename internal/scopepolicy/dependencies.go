package scopepolicy

import (
	"slices"
	"sort"

	"github.com/ajadi/quipu3/internal/domain"
)

// Relation types describe evidence; none conveys permission or semantic truth.
func ValidRelationType(kind string) bool {
	switch kind {
	case "basis", "result", "exception", "replacement", "co-mention", "related_to", "supports", "contradicts", "supersedes":
		return true
	}
	return false
}

// An omitted historical role has the same meaning as unknown. Every role has
// identical privacy semantics, including a reference-only dependency.
func ValidSourceRole(role string) bool {
	return role == "" || role == "unknown" || role == "substantive" || role == "reference-only"
}

// RestrictionSet is disclosure metadata, not authorization. The caller must
// separately authorize source use, destination writes and eventual publication.
type RestrictionSet struct {
	Sources      []Source `json:"sources"`
	Restrictions []string `json:"restrictions"`
}

// ResolveDependencies checks exact versions and constructs the retained AND set.
// Endpoint roots consume the shared resource budget but retain base membership OR:
// they contribute restrictions only when reached through a source dependency.
// One object and one depth level are reserved for the newly derived object.
func (s Snapshot) ResolveDependencies(inputs []Source, endpoints []string) (RestrictionSet, error) {
	var zero RestrictionSet
	if len(inputs) > 255 || len(endpoints) != 0 && len(endpoints) != 2 {
		return zero, domain.Invalid("dependency inputs exceed bound")
	}
	sources := slices.Clone(inputs)
	roots := make([]string, 0, len(sources)+len(endpoints))
	seen := map[string]bool{}
	for i := range sources {
		source := &sources[i]
		if domain.ValidateID(source.ID) != nil || source.Revision < 1 || !ValidSourceRole(source.Role) || seen[source.ID] {
			return zero, domain.Invalid("invalid dependency input")
		}
		if object, ok := s.Objects[source.ID]; !ok || object.Revision != source.Revision {
			return zero, domain.Fail("policy_rejected", "dependency evidence is unavailable")
		}
		if source.Role == "" {
			source.Role = "unknown"
		}
		seen[source.ID] = true
		roots = append(roots, source.ID)
	}
	for _, id := range endpoints {
		if domain.ValidateID(id) != nil {
			return zero, domain.Invalid("invalid relation endpoint")
		}
	}
	if _, err := s.sourceClosures(append(slices.Clone(roots), endpoints...), 1, 255); err != nil {
		return zero, err
	}
	objects, err := s.sourceClosures(roots, 1, 255)
	if err != nil {
		return zero, err
	}
	set := map[string]bool{}
	for _, object := range objects {
		for _, membership := range object.Memberships {
			if !s.Scopes[membership.Scope] || membership.Revision < 1 {
				return zero, domain.Fail("policy_rejected", "dependency membership is unavailable")
			}
			set[membership.Scope] = true
		}
		for _, scope := range object.Guard.Restrictions {
			set[scope] = true
		}
	}
	restrictions := make([]string, 0, len(set))
	for scope := range set {
		restrictions = append(restrictions, scope)
	}
	slices.Sort(restrictions)
	sort.Slice(sources, func(i, j int) bool { return sources[i].ID < sources[j].ID })
	return RestrictionSet{sources, restrictions}, nil
}

func (s Snapshot) sourceClosures(roots []string, initialDepth, maxObjects int) (map[string]Object, error) {
	objects := map[string]Object{}
	visiting := map[string]bool{}
	deepest := map[string]int{}
	var walk func(string, int) error
	walk = func(current string, depth int) error {
		if visiting[current] || depth > 32 {
			return domain.Fail("policy_rejected", "source restriction graph is unavailable")
		}
		if previous, ok := deepest[current]; ok {
			if previous >= depth {
				return nil
			}
		} else if len(deepest) >= maxObjects {
			return domain.Fail("policy_rejected", "source restriction graph exceeds bound")
		}
		deepest[current] = depth
		o, ok := s.Objects[current]
		if !ok || o.Guard.EvidenceState == "erased" || o.Guard.Validate(s.Scopes) != nil {
			return domain.Fail("policy_rejected", "source evidence is unavailable")
		}
		visiting[current] = true
		for _, source := range o.Guard.Sources {
			if s.Objects[source.ID].Revision != source.Revision {
				return domain.Fail("policy_rejected", "source version changed")
			}
			if err := walk(source.ID, depth+1); err != nil {
				return err
			}
		}
		for _, endpoint := range o.Guard.Endpoints {
			if err := walk(endpoint, depth+1); err != nil {
				return err
			}
		}
		delete(visiting, current)
		o.Memberships = slices.Clone(o.Memberships)
		sort.Slice(o.Memberships, func(i, j int) bool { return o.Memberships[i].Scope < o.Memberships[j].Scope })
		o.Guard.Restrictions = slices.Clone(o.Guard.Restrictions)
		slices.Sort(o.Guard.Restrictions)
		o.Guard.Sources = slices.Clone(o.Guard.Sources)
		sort.Slice(o.Guard.Sources, func(i, j int) bool { return o.Guard.Sources[i].ID < o.Guard.Sources[j].ID })
		objects[current] = o
		return nil
	}
	for _, id := range roots {
		if err := walk(id, initialDepth); err != nil {
			return nil, err
		}
	}
	return objects, nil
}
