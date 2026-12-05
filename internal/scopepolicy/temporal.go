package scopepolicy

import (
	"bytes"
	"encoding/json"
	"sort"
	"time"
)

// Normalize clears only the top-level issue and expiry times. Every other
// field, including complete Grants and Permissions with their witnesses, is
// retained for comparison.
// JSON comparison preserves zone offsets; different offsets fail closed as
// unequal even when the nested grant times denote the same instant.
func Normalize(d Decision) Decision {
	d.IssuedAt, d.ExpiresAt = time.Time{}, time.Time{}
	return d
}

// NormalizedEqual compares two complete decisions apart from their top-level
// issue and expiry times. Times inside grants compare by their canonical
// encoding, so equal instants with a different monotonic reading are equal.
func NormalizedEqual(a, b Decision) bool {
	aJSON, err := json.Marshal(Normalize(a))
	if err != nil {
		return false
	}
	bJSON, err := json.Marshal(Normalize(b))
	return err == nil && bytes.Equal(aJSON, bJSON)
}

// Boundary is one instant at which a time-bearing policy record changes
// activity. Expiry is true when the record stops being active at At.
type Boundary struct {
	At     time.Time
	Expiry bool
	Record string
}

// PrincipalBoundaries lists every activity change of each record that resolve
// can consult for principal: its own grants, and for each of its promotions
// the promotion grant and every source grant it references, whoever holds
// it. Resolve reads time only through active(), whose value for one record is
// a single half-open interval, and through expiry narrowing, which Normalize
// clears. Denies and bindings carry no time. Therefore, for one configuration,
// when no boundary lies in (t1, t2] every decision this configuration yields
// for principal at any instant of [t1, t2] is NormalizedEqual to the decision
// resolved at t2 from the same snapshot, selector, operation and mode.
// Valid only for the identical Snapshot; never a substitute for fresh
// re-resolution of every used decision key (adaptive specification section3.4).
func (c Configuration) PrincipalBoundaries(principal string) []Boundary {
	var out []Boundary
	add := func(g Grant, record string) {
		if !g.Active || !g.IssuedAt.Before(g.ExpiresAt) {
			return // never active: no activity change
		}
		out = append(out, Boundary{At: g.IssuedAt, Record: record}, Boundary{At: g.ExpiresAt, Expiry: true, Record: record})
	}
	for _, g := range c.Grants {
		if g.Principal == principal {
			add(g, "grant:"+g.ID)
		}
	}
	for _, p := range c.Promotions {
		if p.Principal != principal {
			continue
		}
		add(p.Grant, "promotion:"+p.ID)
		for _, ref := range p.SourceGrants {
			for _, g := range c.Grants {
				if g.ID == ref.ID {
					add(g, "grant:"+g.ID)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// Crossed returns the boundaries in (from, to], in ascending order.
func Crossed(boundaries []Boundary, from, to time.Time) []Boundary {
	var out []Boundary
	for _, b := range boundaries {
		if b.At.After(from) && !b.At.After(to) {
			out = append(out, b)
		}
	}
	return out
}

// Horizon is the earliest instant after now at which a decision issued at now
// could change after normalization: now+MaxLease or the next boundary,
// whichever comes first. Valid only for the identical Snapshot; never a
// substitute for fresh re-resolution of every used decision key. A
// decision resolved at any instant of [now, Horizon) expires no earlier.
func Horizon(boundaries []Boundary, now time.Time) time.Time {
	horizon := now.Add(MaxLease)
	for _, b := range boundaries {
		if b.At.After(now) && b.At.Before(horizon) {
			horizon = b.At
		}
	}
	return horizon
}
