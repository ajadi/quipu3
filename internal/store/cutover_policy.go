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

type cutoverPrincipalDecision struct {
	SourceID, Principal, TargetPrincipal, TargetUserScope string
}

type cutoverDenyDecision struct {
	SourceID, DenyID, TargetID string
}

// Every source binding and current active deny requires a source-qualified
// decision. There is no implicit drop or quarantine disposition in this slice.
type cutoverPolicyDecisions struct {
	AdoptionDigest, Actor, Reason string
	Principals                    []cutoverPrincipalDecision
	Denies                        []cutoverDenyDecision
}

type cutoverPolicySource struct {
	SourceID, ConfigurationDigest, State string
	Epoch, Revision                      int64
}

// This is a private, non-executable proposal, not authentication or source-use
// authority. It imports no grants/promotions, performs no writes, and cannot
// replace the later owner/source-use, fence, durable journal and apply gates.
type cutoverPolicyPlan struct {
	Format    int
	Adoption  *cutoverAdoptionPlan
	Decisions cutoverPolicyDecisions
	Sources   []cutoverPolicySource
	Policy    scopepolicy.Configuration
	Digest    string
}

func buildCutoverPolicyPlan(ctx context.Context, inputs []*cutoverInventory, mapping cutoverMappingDecisions, adoptions []cutoverAdoptionDecision, proposed cutoverPolicyDecisions, admission scopepolicy.Admission) (*cutoverPolicyPlan, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	bad := func() error { return domain.Invalid("invalid or incomplete cutover policy decisions") }
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if admission == nil {
		return nil, domain.Fail("policy_rejected", "cutover policy admission is required")
	}
	// Bound and copy caller decisions before any callback can change them.
	if !scopepolicy.Text(proposed.AdoptionDigest) || !scopepolicy.Text(proposed.Actor) || !scopepolicy.Text(proposed.Reason) || len(proposed.Principals)+len(proposed.Denies) > scopepolicy.MaxEntries {
		return nil, bad()
	}
	textBytes := len(proposed.AdoptionDigest) + len(proposed.Actor) + len(proposed.Reason)
	for _, p := range proposed.Principals {
		textBytes += len(p.SourceID) + len(p.Principal) + len(p.TargetPrincipal) + len(p.TargetUserScope)
		if textBytes > domain.MaxContentBytes || domain.ValidateID(p.SourceID) != nil || !scopepolicy.Text(p.Principal) || !scopepolicy.Text(p.TargetPrincipal) || p.TargetUserScope != "" && !scopepolicy.ScopeID(p.TargetUserScope) {
			return nil, bad()
		}
	}
	for _, d := range proposed.Denies {
		textBytes += len(d.SourceID) + len(d.DenyID) + len(d.TargetID)
		if textBytes > domain.MaxContentBytes || domain.ValidateID(d.SourceID) != nil || !scopepolicy.Text(d.DenyID) || !canonicalCutoverID(d.TargetID) {
			return nil, bad()
		}
	}
	encoded, err := json.Marshal(proposed)
	if err != nil || len(encoded) > domain.MaxContentBytes {
		return nil, bad()
	}
	var choices cutoverPolicyDecisions
	if json.Unmarshal(encoded, &choices) != nil {
		return nil, bad()
	}
	slices.SortFunc(choices.Principals, func(a, b cutoverPrincipalDecision) int {
		if a.SourceID != b.SourceID {
			return strings.Compare(a.SourceID, b.SourceID)
		}
		return strings.Compare(a.Principal, b.Principal)
	})
	slices.SortFunc(choices.Denies, func(a, b cutoverDenyDecision) int {
		if a.SourceID != b.SourceID {
			return strings.Compare(a.SourceID, b.SourceID)
		}
		return strings.Compare(a.DenyID, b.DenyID)
	})
	a, err := buildCutoverAdoptionPlan(ctx, inputs, mapping, adoptions, admission)
	if err != nil {
		return nil, err
	}
	if a.Digest != choices.AdoptionDigest {
		return nil, bad()
	}
	m := a.Mapping
	aliases, sourceScopes, targetScopes := map[string]string{}, map[string]map[string]bool{}, map[string]bool{}
	independent := 0
	for _, input := range m.Plan.Inputs {
		aliases[input.SourceID] = input.DuplicateOf
		if input.DuplicateOf == "" {
			aliases[input.SourceID] = input.SourceID
			independent++
		}
		sourceScopes[input.SourceID] = map[string]bool{}
	}
	// Source users remain distinct identities. Membership deny subjects must
	// also have an injective source-local scope, checked below when mapped.
	scopeOwners := map[string]map[string]bool{}
	for key, target := range m.Scopes {
		targetScopes[target] = true
		if scopeOwners[target] == nil {
			scopeOwners[target] = map[string]bool{}
		}
		// Physical legacy scopes also matter: mapping one onto another
		// source's denied canonical scope would broaden that deny.
		scopeOwners[target][aliases[key.SourceID]] = true
		if strings.HasPrefix(target, "user:") && len(scopeOwners[target]) > 1 {
			return nil, bad()
		}
		if key.Kind == "canonical" {
			sourceScopes[key.SourceID][key.LocalKey] = true
		}
	}
	policies, receipts, err := cutoverCurrentPolicies(ctx, inputs, m.Plan, sourceScopes)
	if err != nil {
		return nil, err
	}
	result := &cutoverPolicyPlan{Format: 1, Adoption: a, Decisions: choices, Sources: receipts,
		Policy: scopepolicy.Configuration{Version: scopepolicy.Version, Bindings: []scopepolicy.Binding{}, Grants: []scopepolicy.Grant{}, Denies: []scopepolicy.Deny{}, Promotions: []scopepolicy.Promotion{}}}
	admit := func(record any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := admitAuthorization(ctx, admission, record); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return domain.Fail("policy_rejected", "cutover policy was rejected by WritePolicy")
		}
		return ctx.Err()
	}
	if err = admit(choices); err != nil {
		return nil, err
	}
	principalChoices, denyChoices := map[cutoverIDKey]cutoverPrincipalDecision{}, map[cutoverIDKey]cutoverDenyDecision{}
	for _, p := range choices.Principals {
		key := cutoverIDKey{p.SourceID, p.Principal}
		if principalChoices[key].SourceID != "" {
			return nil, bad()
		}
		principalChoices[key] = p
	}
	for _, d := range choices.Denies {
		key := cutoverIDKey{d.SourceID, d.DenyID}
		if denyChoices[key].SourceID != "" {
			return nil, bad()
		}
		denyChoices[key] = d
	}
	principals := map[cutoverIDKey]string{}
	principalOwners, denyOwners := map[string]cutoverIDKey{}, map[string]cutoverIDKey{}
	aliasPrincipals, aliasDenies := map[cutoverIDKey]string{}, map[cutoverIDKey]string{}
	sourceIDs := map[string]bool{}
	for _, input := range m.Plan.Inputs {
		policy, ok := policies[input.SourceID]
		if !ok {
			continue
		}
		// Decode all sources before these callbacks; raw row digests were bound
		// to the rebuilt plan, so callbacks cannot substitute weaker source policy.
		if err = admit(policy); err != nil {
			return nil, err
		}
		for _, g := range policy.Grants {
			sourceIDs[strings.ToLower(g.ID)] = true
		}
		for _, d := range policy.Denies {
			sourceIDs[strings.ToLower(d.ID)] = true
		}
		for _, p := range policy.Promotions {
			sourceIDs[strings.ToLower(p.ID)] = true
		}
		for _, b := range policy.Bindings {
			key := cutoverIDKey{input.SourceID, b.Principal}
			choice, found := principalChoices[key]
			if !found {
				return nil, bad()
			}
			delete(principalChoices, key)
			user := ""
			if b.Resolution == "bound" {
				user = m.Scopes[cutoverScopeKey{input.SourceID, "canonical", b.UserScope}]
			}
			if choice.TargetUserScope != user {
				return nil, bad()
			}
			owner := cutoverIDKey{aliases[input.SourceID], b.Principal}
			if old, exists := principalOwners[choice.TargetPrincipal]; exists && old != owner {
				return nil, bad()
			}
			if old := aliasPrincipals[owner]; old != "" && old != choice.TargetPrincipal {
				return nil, bad()
			}
			principals[key], aliasPrincipals[owner] = choice.TargetPrincipal, choice.TargetPrincipal
			if _, exists := principalOwners[choice.TargetPrincipal]; !exists {
				result.Policy.Bindings = append(result.Policy.Bindings, scopepolicy.Binding{Principal: choice.TargetPrincipal, UserScope: user, Resolution: b.Resolution, Revision: 1})
			}
			principalOwners[choice.TargetPrincipal] = owner
		}
	}
	for _, input := range m.Plan.Inputs {
		for _, source := range policies[input.SourceID].Denies {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !source.Active {
				continue
			}
			key := cutoverIDKey{input.SourceID, source.ID}
			choice, found := denyChoices[key]
			if !found || sourceIDs[choice.TargetID] {
				return nil, bad()
			}
			delete(denyChoices, key)
			d := scopepolicy.Deny{ID: choice.TargetID, Kind: source.Kind, Subject: source.Subject, Operation: source.Operation, Active: true, Revision: 1}
			if source.Principal != "" {
				d.Principal = principals[cutoverIDKey{input.SourceID, source.Principal}]
			}
			switch source.Kind {
			case "identity", "principal", "operation":
				if independent != 1 {
					return nil, domain.Fail("not_available", "source-global deny requires an independently isolated policy domain")
				}
				if source.Kind == "identity" {
					d.Subject = m.Scopes[cutoverScopeKey{input.SourceID, "canonical", source.Subject}]
				}
				if source.Kind == "principal" {
					d.Subject = principals[cutoverIDKey{input.SourceID, source.Subject}]
				}
			case "object":
				d.Subject = m.Objects[cutoverIDKey{input.SourceID, source.Subject}]
				if d.Subject == "" {
					return nil, domain.Fail("not_available", "source deny object has no explicit identity mapping")
				}
			case "membership":
				d.Subject = m.Scopes[cutoverScopeKey{input.SourceID, "canonical", source.Subject}]
				if len(scopeOwners[d.Subject]) != 1 {
					return nil, domain.Fail("not_available", "source deny membership has no isolated scope mapping")
				}
			default:
				return nil, bad()
			}
			owner := cutoverIDKey{aliases[input.SourceID], source.ID}
			if old, exists := denyOwners[d.ID]; exists && old != owner {
				return nil, bad()
			}
			if old := aliasDenies[owner]; old != "" && old != d.ID {
				return nil, bad()
			}
			if _, exists := denyOwners[d.ID]; !exists {
				result.Policy.Denies = append(result.Policy.Denies, d)
			}
			denyOwners[d.ID], aliasDenies[owner] = owner, d.ID
		}
	}
	if len(principalChoices) != 0 || len(denyChoices) != 0 {
		return nil, bad()
	}
	slices.SortFunc(result.Policy.Bindings, func(a, b scopepolicy.Binding) int { return strings.Compare(a.Principal, b.Principal) })
	slices.SortFunc(result.Policy.Denies, func(a, b scopepolicy.Deny) int { return strings.Compare(a.ID, b.ID) })
	if result.Policy.Validate(targetScopes) != nil {
		return nil, bad()
	}
	if err = admit(result.Policy); err != nil {
		return nil, err
	}
	for _, receipt := range receipts {
		if err = admit(receipt); err != nil {
			return nil, err
		}
	}
	result.Digest, err = cutoverPlanHash(struct {
		Format         int
		AdoptionDigest string
		Decisions      cutoverPolicyDecisions
		Sources        []cutoverPolicySource
		Policy         scopepolicy.Configuration
	}{result.Format, a.Digest, choices, receipts, result.Policy})
	if err != nil {
		return nil, bad()
	}
	return result, ctx.Err()
}

// Only current native policy is eligible. Authorization history and ancestral
// 009 receipts remain evidence. Absence before v8 is recorded, not permission.
func cutoverCurrentPolicies(ctx context.Context, inputs []*cutoverInventory, plan *cutoverPlan, scopes map[string]map[string]bool) (map[string]scopepolicy.Configuration, []cutoverPolicySource, error) {
	bad := func() error { return domain.Invalid("invalid cutover source policy evidence") }
	expected := map[cutoverIDKey]string{}
	for _, row := range plan.Rows {
		if row.Table != "authorization_config" && row.Table != "policy_state" {
			continue
		}
		key := cutoverIDKey{row.SourceID, row.Table}
		if expected[key] != "" {
			return nil, nil, bad()
		}
		expected[key] = row.Digest
	}
	rows := map[cutoverIDKey]cutoverRow{}
	for _, input := range inputs {
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			if row.Table != "authorization_config" && row.Table != "policy_state" {
				continue
			}
			key := cutoverIDKey{input.SourceID, row.Table}
			digest, err := cutoverPlanHash(row)
			if err != nil || digest != expected[key] || rows[key].Table != "" || row.Values["singleton"] != int64(1) {
				return nil, nil, bad()
			}
			rows[key] = row
		}
	}
	policies, receipts := map[string]scopepolicy.Configuration{}, []cutoverPolicySource{}
	for _, input := range plan.Inputs {
		r := cutoverPolicySource{SourceID: input.SourceID, State: "no_native_policy"}
		if input.Schema >= 7 {
			r.Epoch, _ = rows[cutoverIDKey{input.SourceID, "policy_state"}].Values["epoch"].(int64)
			if r.Epoch < 1 {
				return nil, nil, bad()
			}
		}
		if input.Schema >= 8 {
			key := cutoverIDKey{input.SourceID, "authorization_config"}
			row := rows[key]
			raw, ok := row.Values["configuration"].(string)
			r.Revision, _ = row.Values["revision"].(int64)
			if !ok || r.Revision < 1 {
				return nil, nil, bad()
			}
			policy, err := decodeCutoverPolicy(raw, scopes[input.SourceID])
			if err != nil {
				return nil, nil, err
			}
			policies[input.SourceID] = policy
			r.ConfigurationDigest, r.State = expected[key], "explicit_mapping_required"
		}
		receipts = append(receipts, r)
	}
	return policies, receipts, nil
}
