package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// All identities here are source-local evidence. Neither an existing canonical
// membership nor a physical legacy scope grants authority in the new Core.
type cutoverPlanScope struct {
	SourceID, Kind, LocalKey, Family, LocalID, State string
}

type cutoverPlanAdoption struct {
	SourceID, AtomID, SourceModel, EvidenceState, GuardDigest, State string
	Revision, GuardRevision                                          int64
}

type cutoverPlanMembership struct {
	SourceID, AtomID, ScopeID, State string
	Revision                         int64
	Active                           bool
}

type cutoverPlanReference struct {
	SourceID, AtomID, Kind, TargetID, State, Reason string
	ExpectedRevision, ObservedRevision              int64
}

func appendCutoverPolicyEvidence(ctx context.Context, plan *cutoverPlan, input *cutoverInventory) error {
	atoms := map[string]map[string]any{}
	guards := map[string]scopepolicy.Guard{}
	guardRows := map[string]cutoverRow{}
	scopes, physical := map[string]bool{}, map[string]bool{}
	bindings := map[string]string{}
	quarantine := func(reason, key string) {
		plan.Quarantines = append(plan.Quarantines, cutoverPlanQuarantine{Reason: reason, Key: key, Sources: []string{input.SourceID}})
	}
	for _, row := range input.Rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch row.Table {
		case "atoms":
			id, _ := row.Values["id"].(string)
			atoms[id] = row.Values
		case "scopes", "scope_registry":
			s := cutoverPlanScope{SourceID: input.SourceID, State: "requires_decision"}
			if row.Table == "scopes" {
				s.Kind = "physical"
				s.LocalKey, _ = row.Values["scope_key"].(string)
				s.Family, _ = row.Values["mode"].(string)
				s.LocalID, _ = row.Values["project_id"].(string)
				physical[s.LocalKey] = true
			} else {
				s.Kind = "canonical"
				s.LocalKey, _ = row.Values["scope_id"].(string)
				s.Family, _ = row.Values["family"].(string)
				s.LocalID, _ = row.Values["local_id"].(string)
				scopes[s.LocalKey] = true
				if !scopepolicy.ScopeID(s.LocalKey) || s.LocalKey != s.Family+":"+s.LocalID {
					quarantine("invalid_scope_identity", s.LocalKey)
				}
			}
			plan.Scopes = append(plan.Scopes, s)
		case "legacy_scope_bindings":
			key, _ := row.Values["physical_scope"].(string)
			bindings[key], _ = row.Values["scope_id"].(string)
		case "object_guards":
			id, _ := row.Values["atom_id"].(string)
			guardRows[id] = row
		}
	}
	for id, row := range guardRows {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Exact current DDL does not prove that historical inserts ran its
		// triggers. A legacy object cannot supply target-model guard evidence.
		if atoms[id] == nil || atoms[id]["authorization_model"] != scopepolicy.Version {
			quarantine("guard_model_mismatch", id)
			continue
		}
		raw, ok := row.Values["guard"].(string)
		var guard scopepolicy.Guard
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		revision, revOK := row.Values["revision"].(int64)
		if !ok || !revOK || revision < 1 || decoder.Decode(&guard) != nil || guard.Validate(scopes) != nil {
			quarantine("invalid_disclosure_guard", id)
			continue
		}
		guards[id] = guard
	}
	// A dependency must resolve inside this source, even when another source
	// happens to contain the same UUID or a matching revision.
	dependencies := map[string][]string{}
	addReference := func(id, kind, target string, revision int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(plan.References) >= cutoverMaxRows {
			return cutoverReadError()
		}
		r := cutoverPlanReference{SourceID: input.SourceID, AtomID: id, Kind: kind, TargetID: target, ExpectedRevision: revision, State: "requires_decision"}
		switch kind {
		case "source", "endpoint":
			a, exists := atoms[target]
			if !exists {
				r.Reason = "missing_reference"
			} else {
				r.ObservedRevision, _ = a["revision"].(int64)
				dependencies[id] = append(dependencies[id], target)
				if revision != 0 && revision != r.ObservedRevision {
					r.Reason = "stale_reference"
				} else if guards[target].EvidenceState == "erased" {
					r.Reason = "erased_reference"
				}
			}
		case "membership", "restriction", "origin_binding":
			if !scopes[target] {
				r.Reason = "missing_scope_reference"
			}
		case "physical_origin":
			if !physical[target] {
				r.Reason = "missing_physical_origin"
			}
		default:
			return cutoverReadError()
		}
		if r.Reason != "" {
			r.State = "quarantined"
			quarantine(r.Reason, id)
		}
		plan.References = append(plan.References, r)
		return nil
	}
	for _, row := range input.Rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if row.Table == "atom_memberships" {
			m := cutoverPlanMembership{SourceID: input.SourceID, State: "requires_decision"}
			m.AtomID, _ = row.Values["atom_id"].(string)
			m.ScopeID, _ = row.Values["scope_id"].(string)
			m.Revision, _ = row.Values["revision"].(int64)
			active, ok := row.Values["active"].(int64)
			m.Active = active == 1
			if !ok || active < 0 || active > 1 || m.Revision < 1 || atoms[m.AtomID] == nil {
				quarantine("invalid_membership", m.AtomID)
			}
			plan.Memberships = append(plan.Memberships, m)
			if err := addReference(m.AtomID, "membership", m.ScopeID, 0); err != nil {
				return err
			}
		}
		if row.Table != "atoms" {
			continue
		}
		id, _ := row.Values["id"].(string)
		a := cutoverPlanAdoption{SourceID: input.SourceID, AtomID: id, SourceModel: "legacy", State: "requires_decision"}
		a.Revision, _ = row.Values["revision"].(int64)
		if input.Version >= 8 {
			a.SourceModel, _ = row.Values["authorization_model"].(string)
		}
		if a.Revision < 1 || !slices.Contains([]string{"legacy", scopepolicy.Version}, a.SourceModel) {
			quarantine("invalid_adoption_identity", id)
		}
		origin, _ := row.Values["scope_key"].(string)
		if err := addReference(id, "physical_origin", origin, 0); err != nil {
			return err
		}
		if input.Version >= 7 {
			if err := addReference(id, "origin_binding", bindings[origin], 0); err != nil {
				return err
			}
		}
		if guardRow, exists := guardRows[id]; exists {
			a.GuardRevision, _ = guardRow.Values["revision"].(int64)
			var err error
			a.GuardDigest, err = cutoverPlanHash(guardRow)
			if err != nil {
				return err
			}
		}
		guard, hasGuard := guards[id]
		a.EvidenceState = guard.EvidenceState // Never invent available legacy evidence.
		if a.SourceModel == scopepolicy.Version && !hasGuard {
			quarantine("missing_valid_disclosure_guard", id)
		}
		plan.Adoptions = append(plan.Adoptions, a)
		for _, source := range guard.Sources {
			if err := addReference(id, "source", source.ID, source.Revision); err != nil {
				return err
			}
		}
		for _, endpoint := range guard.Endpoints {
			if err := addReference(id, "endpoint", endpoint, 0); err != nil {
				return err
			}
		}
		for _, restriction := range guard.Restrictions {
			if err := addReference(id, "restriction", restriction, 0); err != nil {
				return err
			}
		}
	}
	// Remove dependency-free nodes iteratively; the remainder contains cycles
	// and their dependents. No recursive stack or unbounded graph walk is needed.
	pending, reverse := map[string]int{}, map[string][]string{}
	for id := range atoms {
		pending[id] = len(dependencies[id])
		for _, target := range dependencies[id] {
			reverse[target] = append(reverse[target], id)
		}
	}
	var queue []string
	for id, count := range pending {
		if count == 0 {
			queue = append(queue, id)
		}
	}
	for head := 0; head < len(queue); head++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, dependent := range reverse[queue[head]] {
			pending[dependent]--
			if pending[dependent] == 0 {
				queue = append(queue, dependent)
			}
		}
	}
	for id, count := range pending {
		if count > 0 {
			quarantine("cyclic_reference_dependency", id)
		}
	}
	return nil
}
