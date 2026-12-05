package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type cutoverAdoptionMembership struct {
	Scope                          string
	Active                         bool
	SourceRevision, TargetRevision int64
}

// Legacy choices use the explicitly mapped target namespace. They supply
// evidence, not an authenticated owner or permission to use source material.
type cutoverLegacyAdoption struct {
	Basis       string
	Memberships []cutoverAdoptionMembership
	Guard       scopepolicy.Guard
}

type cutoverAdoptionDecision struct {
	SourceID, AtomID, Reason string
	Legacy                   *cutoverLegacyAdoption
}

type cutoverAdoptionBaseline struct {
	SourceID, AtomID, TargetID, SourceModel, Reason, Basis                   string
	SourceRevision, SourceGuardRevision, TargetRevision, TargetGuardRevision int64
	Memberships                                                              []cutoverAdoptionMembership
	Guard                                                                    scopepolicy.Guard
}

// An adoption plan remains non-executable: authenticated source/owner authority,
// active-deny dispositions, history receipts, fencing and validation are separate
// mandatory apply gates. In particular, unavailable evidence is not quarantine.
type cutoverAdoptionPlan struct {
	Mapping   *cutoverIdentityMapping
	Baselines []cutoverAdoptionBaseline
	Digest    string
}

func buildCutoverAdoptionPlan(ctx context.Context, inputs []*cutoverInventory, mapping cutoverMappingDecisions, choices []cutoverAdoptionDecision, admission scopepolicy.Admission) (*cutoverAdoptionPlan, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	bad := func() error { return domain.Invalid("invalid or incomplete cutover adoption decisions") }
	m, err := resolveCutoverMappings(ctx, inputs, mapping, admission)
	if err != nil {
		return nil, err
	}
	if len(choices) != len(m.Plan.Adoptions) || len(choices) > cutoverMaxRows {
		return nil, bad()
	}
	snapshot := scopepolicy.Snapshot{CoreID: mapping.TargetCoreID, Scopes: map[string]bool{}, Objects: map[string]scopepolicy.Object{}}
	localScopes := map[string]map[string]bool{}
	for key, target := range m.Scopes {
		if localScopes[key.SourceID] == nil {
			localScopes[key.SourceID] = map[string]bool{}
		}
		localScopes[key.SourceID][target], snapshot.Scopes[target] = true, true
	}
	pending := map[cutoverIDKey]cutoverAdoptionDecision{}
	var totalBytes int
	for _, choice := range choices {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key := cutoverIDKey{choice.SourceID, choice.AtomID}
		if domain.ValidateID(choice.SourceID) != nil || domain.ValidateID(choice.AtomID) != nil || !scopepolicy.Text(choice.Reason) || pending[key].SourceID != "" {
			return nil, bad()
		}
		if l := choice.Legacy; l != nil {
			// Validate text before JSON can replace invalid UTF-8, and bound
			// caller strings before allocating a serialized copy.
			if !scopepolicy.Text(l.Basis) || len(l.Memberships) > cutoverMaxRows || len(l.Guard.Sources) > 256 || len(l.Guard.Endpoints) > 2 || len(l.Guard.Restrictions) > scopepolicy.MaxEntries {
				return nil, bad()
			}
			textBytes := len(l.Basis) + len(choice.Reason) + len(l.Guard.EvidenceState) + len(l.Guard.RelationType)
			seen := map[string]bool{}
			for _, member := range l.Memberships {
				textBytes += len(member.Scope)
				if textBytes > domain.MaxContentBytes || !scopepolicy.ScopeID(member.Scope) || !localScopes[choice.SourceID][member.Scope] || seen[member.Scope] {
					return nil, bad()
				}
				seen[member.Scope] = true
			}
			for _, source := range l.Guard.Sources {
				textBytes += len(source.ID) + len(source.Role)
			}
			for _, endpoint := range l.Guard.Endpoints {
				textBytes += len(endpoint)
			}
			for _, restriction := range l.Guard.Restrictions {
				textBytes += len(restriction)
			}
			if textBytes > domain.MaxContentBytes || l.Guard.Validate(localScopes[choice.SourceID]) != nil {
				return nil, bad()
			}
		}
		// Copy mutable owner choices and bound their complete serialized form.
		raw, err := json.Marshal(choice)
		totalBytes += len(raw)
		if err != nil || len(raw) > domain.MaxContentBytes || totalBytes > cutoverMaxExportBytes {
			return nil, bad()
		}
		var copied cutoverAdoptionDecision
		if json.Unmarshal(raw, &copied) != nil {
			return nil, bad()
		}
		pending[key] = copied
	}
	guards := map[cutoverIDKey]struct{ raw, digest string }{}
	for _, input := range inputs {
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if row.Table == "object_guards" {
				id, _ := row.Values["atom_id"].(string)
				digest, err := cutoverPlanHash(row)
				if err != nil {
					return nil, bad()
				}
				raw, _ := row.Values["guard"].(string)
				guards[cutoverIDKey{input.SourceID, id}] = struct{ raw, digest string }{raw, digest}
			}
		}
	}
	live := map[cutoverIDKey]cutoverPlanAdoption{}
	localTargets := map[string]map[string]bool{}
	for _, a := range m.Plan.Adoptions {
		key := cutoverIDKey{a.SourceID, a.AtomID}
		live[key] = a
		if localTargets[a.SourceID] == nil {
			localTargets[a.SourceID] = map[string]bool{}
		}
		localTargets[a.SourceID][m.Objects[key]] = true
	}
	memberships := map[cutoverIDKey][]cutoverAdoptionMembership{}
	for _, member := range m.Plan.Memberships {
		key := cutoverIDKey{member.SourceID, member.AtomID}
		target := m.Scopes[cutoverScopeKey{member.SourceID, "canonical", member.ScopeID}]
		memberships[key] = append(memberships[key], cutoverAdoptionMembership{target, member.Active, member.Revision, 1})
	}
	result := &cutoverAdoptionPlan{Mapping: m}
	aliases := map[string]string{}
	for _, a := range m.Plan.Adoptions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key := cutoverIDKey{a.SourceID, a.AtomID}
		choice, ok := pending[key]
		if !ok {
			return nil, bad()
		}
		delete(pending, key)
		b := cutoverAdoptionBaseline{SourceID: a.SourceID, AtomID: a.AtomID, TargetID: m.Objects[key], SourceModel: a.SourceModel, Reason: choice.Reason, SourceRevision: a.Revision, SourceGuardRevision: a.GuardRevision, TargetRevision: 1, TargetGuardRevision: 1}
		if a.SourceModel == "legacy" {
			if choice.Legacy == nil || !scopepolicy.Text(choice.Legacy.Basis) {
				return nil, bad()
			}
			b.Basis, b.Memberships, b.Guard = choice.Legacy.Basis, choice.Legacy.Memberships, choice.Legacy.Guard
			if b.Memberships == nil {
				return nil, bad()
			}
			for _, member := range b.Memberships {
				// A new legacy adoption must not invent historical revisions.
				if member.SourceRevision != 0 || member.TargetRevision != 1 {
					return nil, bad()
				}
			}
		} else {
			if choice.Legacy != nil || a.SourceModel != scopepolicy.Version || guards[key].digest != a.GuardDigest {
				return nil, bad()
			}
			b.Memberships = memberships[key]
			decoder := json.NewDecoder(strings.NewReader(guards[key].raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&b.Guard) != nil {
				return nil, bad()
			}
			for i, source := range b.Guard.Sources {
				sourceKey := cutoverIDKey{a.SourceID, source.ID}
				if live[sourceKey].Revision != source.Revision {
					return nil, bad()
				}
				b.Guard.Sources[i].ID, b.Guard.Sources[i].Revision = m.Objects[sourceKey], 1
			}
			for i, endpoint := range b.Guard.Endpoints {
				b.Guard.Endpoints[i] = m.Objects[cutoverIDKey{a.SourceID, endpoint}]
			}
			for i, restriction := range b.Guard.Restrictions {
				b.Guard.Restrictions[i] = m.Scopes[cutoverScopeKey{a.SourceID, "canonical", restriction}]
			}
		}
		if len(b.Memberships) > cutoverMaxRows || b.Guard.Validate(localScopes[a.SourceID]) != nil {
			return nil, bad()
		}
		for _, source := range b.Guard.Sources {
			if source.Revision != 1 || !localTargets[a.SourceID][source.ID] {
				return nil, bad()
			}
		}
		for _, endpoint := range b.Guard.Endpoints {
			if !localTargets[a.SourceID][endpoint] {
				return nil, bad()
			}
		}
		slices.SortFunc(b.Memberships, func(a, b cutoverAdoptionMembership) int { return strings.Compare(a.Scope, b.Scope) })
		slices.SortFunc(b.Guard.Sources, func(a, b scopepolicy.Source) int { return strings.Compare(a.ID, b.ID) })
		slices.Sort(b.Guard.Restrictions)
		object := scopepolicy.Object{ID: b.TargetID, Revision: 1, Guard: b.Guard}
		for i, member := range b.Memberships {
			if !localScopes[a.SourceID][member.Scope] || member.TargetRevision != 1 || i > 0 && member.Scope == b.Memberships[i-1].Scope {
				return nil, bad()
			}
			if member.Active {
				object.Memberships = append(object.Memberships, scopepolicy.Membership{Scope: member.Scope, Revision: 1})
			}
		}
		comparison := b
		comparison.SourceID = ""
		digest, err := cutoverPlanHash(comparison)
		if err != nil {
			return nil, bad()
		}
		if previous := aliases[b.TargetID]; previous != "" && previous != digest {
			return nil, domain.Invalid("duplicate source adoption decisions disagree")
		}
		aliases[b.TargetID] = digest
		snapshot.Objects[b.TargetID] = object
		result.Baselines = append(result.Baselines, b)
	}
	// Use the complete mapped graph, independent of import order. Closure includes
	// retained restrictions and active memberships; inactive rows stay inactive.
	for i := range result.Baselines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := &result.Baselines[i]
		dependencies, err := snapshot.ResolveDependencies(b.Guard.Sources, b.Guard.Endpoints)
		if err != nil {
			return nil, domain.Fail("policy_rejected", "cutover adoption dependencies are unavailable")
		}
		b.Guard.Restrictions = append(slices.Clone(b.Guard.Restrictions), dependencies.Restrictions...)
		slices.Sort(b.Guard.Restrictions)
		b.Guard.Restrictions = slices.Compact(b.Guard.Restrictions)
		if b.Guard.Validate(snapshot.Scopes) != nil {
			return nil, bad()
		}
		raw, err := json.Marshal(b)
		totalBytes += len(raw)
		if err != nil || len(raw) > domain.MaxContentBytes || totalBytes > cutoverMaxExportBytes {
			return nil, bad()
		}
	}
	for _, baseline := range result.Baselines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := admitAuthorization(ctx, admission, baseline); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, domain.Fail("policy_rejected", "cutover adoption was rejected by WritePolicy")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.Digest, err = cutoverPlanHash(struct {
		Mapping   string
		Baselines []cutoverAdoptionBaseline
	}{m.DecisionDigest, result.Baselines})
	if err != nil {
		return nil, bad()
	}
	return result, ctx.Err()
}
