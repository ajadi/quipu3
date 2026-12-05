package store

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type cutoverScopeKey struct {
	SourceID, Kind, LocalKey string
}

type cutoverIDKey struct {
	SourceID, LocalID string
}

type cutoverGenerationKey struct {
	SourceID string
	LocalID  int64
}

type cutoverScopeDecision struct {
	SourceID, Kind, LocalKey, TargetScope string
}

type cutoverIDDecision struct {
	SourceID, LocalID, TargetID string
}

type cutoverGenerationDecision struct {
	SourceID          string
	LocalID, TargetID int64
	TargetStatus      string
}

// Decisions name every source-local identity explicitly, including aliases.
// They bind evidence; they do not adopt objects, import authority or enable apply.
type cutoverMappingDecisions struct {
	PlanDigest, TargetCoreID, Actor, Reason string
	Scopes                                  []cutoverScopeDecision
	Objects, Events                         []cutoverIDDecision
	Generations                             []cutoverGenerationDecision
	ResolvedQuarantines                     []string // exact quarantine receipt digests
}

type cutoverIdentityMapping struct {
	Plan            *cutoverPlan
	Decisions       cutoverMappingDecisions
	DecisionDigest  string
	Scopes          map[cutoverScopeKey]string
	Objects, Events map[cutoverIDKey]string
	Generations     map[cutoverGenerationKey]cutoverGenerationDecision
}

func resolveCutoverMappings(ctx context.Context, inputs []*cutoverInventory, proposed cutoverMappingDecisions, admission scopepolicy.Admission) (*cutoverIdentityMapping, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if admission == nil {
		return nil, domain.Fail("policy_rejected", "cutover mapping admission is required")
	}
	if !scopepolicy.Text(proposed.Actor) || !scopepolicy.Text(proposed.Reason) || !canonicalCutoverID(proposed.TargetCoreID) ||
		len(proposed.Scopes)+len(proposed.Objects)+len(proposed.Events)+len(proposed.Generations)+len(proposed.ResolvedQuarantines) > cutoverMaxRows {
		return nil, domain.Invalid("invalid cutover mapping decisions")
	}
	plan, err := buildCutoverPlan(ctx, inputs)
	if err != nil {
		return nil, err
	}
	digest, err := cutoverPlanHash(plan)
	if err != nil {
		return nil, err
	}
	if proposed.PlanDigest != digest {
		return nil, domain.Fail("not_available", "cutover decisions do not match current evidence")
	}
	if err = validateCutoverTargetCore(inputs, proposed.TargetCoreID); err != nil {
		return nil, err
	}
	aliases := map[string]string{}
	for _, input := range plan.Inputs {
		if strings.EqualFold(proposed.TargetCoreID, input.CoreID) {
			return nil, domain.Invalid("cutover requires a distinct target Core identity")
		}
		aliases[input.SourceID] = input.SourceID
		if input.DuplicateOf != "" {
			aliases[input.SourceID] = input.DuplicateOf
		}
	}
	// A receipt acknowledgement cannot turn invalid evidence into a valid object.
	resolved := map[string]bool{}
	for _, receipt := range proposed.ResolvedQuarantines {
		if len(receipt) != 64 || resolved[receipt] {
			return nil, domain.Invalid("invalid cutover quarantine decisions")
		}
		resolved[receipt] = true
	}
	var accepted []string
	for _, q := range plan.Quarantines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !slices.Contains([]string{"divergent_core_identity", "project_mapping_required", "divergent_object_history", "divergent_event_uuid", "generation_lifecycle_required"}, q.Reason) {
			return nil, domain.Fail("not_available", "cutover evidence requires repair or separate quarantine")
		}
		key, err := cutoverPlanHash(q)
		if err != nil {
			return nil, err
		}
		if !resolved[key] {
			return nil, domain.Invalid("cutover ambiguity requires an explicit receipt decision")
		}
		delete(resolved, key)
		accepted = append(accepted, key)
	}
	if len(resolved) != 0 {
		return nil, domain.Invalid("unknown cutover quarantine decision")
	}
	m := &cutoverIdentityMapping{Plan: plan, Scopes: map[cutoverScopeKey]string{}, Objects: map[cutoverIDKey]string{}, Events: map[cutoverIDKey]string{}, Generations: map[cutoverGenerationKey]cutoverGenerationDecision{}}
	m.Decisions = cutoverMappingDecisions{PlanDigest: digest, TargetCoreID: proposed.TargetCoreID, Actor: proposed.Actor, Reason: proposed.Reason, ResolvedQuarantines: accepted}
	if err = m.resolveScopes(ctx, proposed.Scopes, aliases); err != nil {
		return nil, err
	}
	var objects, events []cutoverIDKey
	// Historical rows may outlive their object. They still need an identity
	// decision, without inventing a live object or an adoption requirement.
	objectKeys := map[cutoverIDKey]bool{}
	for _, input := range inputs {
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			id, _ := row.Values["atom_id"].(string)
			if row.Table == "atoms" {
				id, _ = row.Values["id"].(string)
			}
			if id != "" {
				objectKeys[cutoverIDKey{input.SourceID, id}] = true
			}
		}
	}
	for key := range objectKeys {
		objects = append(objects, key)
	}
	slices.SortFunc(objects, func(a, b cutoverIDKey) int {
		if order := cmp.Compare(a.SourceID, b.SourceID); order != 0 {
			return order
		}
		return cmp.Compare(a.LocalID, b.LocalID)
	})
	for _, row := range plan.Rows {
		if row.Table != "events" {
			continue
		}
		var key []string
		if json.Unmarshal([]byte(row.LocalKey), &key) != nil || len(key) != 1 {
			return nil, cutoverReadError()
		}
		events = append(events, cutoverIDKey{row.SourceID, key[0]})
	}
	m.Objects, m.Decisions.Objects, err = resolveCutoverIDs(ctx, objects, proposed.Objects, aliases)
	if err != nil {
		return nil, err
	}
	m.Events, m.Decisions.Events, err = resolveCutoverIDs(ctx, events, proposed.Events, aliases)
	if err != nil {
		return nil, err
	}
	if err = m.resolveGenerations(ctx, proposed.Generations); err != nil {
		return nil, err
	}
	// Physical origins and their recorded canonical bindings must agree. A mapping
	// cannot silently change the meaning of an origin while preserving its label.
	for _, input := range inputs {
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if row.Table != "legacy_scope_bindings" {
				continue
			}
			physical, _ := row.Values["physical_scope"].(string)
			canonical, _ := row.Values["scope_id"].(string)
			if m.Scopes[cutoverScopeKey{input.SourceID, "physical", physical}] != m.Scopes[cutoverScopeKey{input.SourceID, "canonical", canonical}] {
				return nil, domain.Invalid("cutover origin mappings disagree")
			}
		}
	}
	// Admission sees independent bounded records before they can be journaled.
	// Callbacks receive JSON copies and cannot mutate the accepted mapping.
	admit := func(record any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := admitAuthorization(ctx, admission, record); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return domain.Fail("policy_rejected", "cutover mapping was rejected by WritePolicy")
		}
		return nil
	}
	if err = admit(struct{ PlanDigest, TargetCoreID, Actor, Reason string }{digest, proposed.TargetCoreID, proposed.Actor, proposed.Reason}); err != nil {
		return nil, err
	}
	for _, record := range m.Decisions.Scopes {
		if err = admit(record); err != nil {
			return nil, err
		}
	}
	for _, records := range [][]cutoverIDDecision{m.Decisions.Objects, m.Decisions.Events} {
		for _, record := range records {
			if err = admit(record); err != nil {
				return nil, err
			}
		}
	}
	for _, record := range m.Decisions.Generations {
		if err = admit(record); err != nil {
			return nil, err
		}
	}
	for _, record := range m.Decisions.ResolvedQuarantines {
		if err = admit(record); err != nil {
			return nil, err
		}
	}
	m.DecisionDigest, err = cutoverPlanHash(m.Decisions)
	if err != nil {
		return nil, err
	}
	return m, ctx.Err()
}

func (m *cutoverIdentityMapping) resolveScopes(ctx context.Context, proposed []cutoverScopeDecision, aliases map[string]string) error {
	if len(proposed) != len(m.Plan.Scopes) {
		return domain.Invalid("cutover must map every source scope")
	}
	pending := map[cutoverScopeKey]cutoverScopeDecision{}
	for _, d := range proposed {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := cutoverScopeKey{d.SourceID, d.Kind, d.LocalKey}
		if domain.ValidateID(d.SourceID) != nil || (d.Kind != "physical" && d.Kind != "canonical") ||
			len(d.LocalKey) == 0 || len(d.LocalKey) > domain.MaxContentBytes || !scopepolicy.ScopeID(d.TargetScope) || pending[key].SourceID != "" {
			return domain.Invalid("invalid cutover scope mapping")
		}
		pending[key] = d
	}
	targets := map[cutoverScopeKey]string{}
	canonical := map[cutoverIDKey]string{}
	for _, scope := range m.Plan.Scopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := cutoverScopeKey{scope.SourceID, scope.Kind, scope.LocalKey}
		d, ok := pending[key]
		if !ok {
			return domain.Invalid("cutover scope mapping is missing")
		}
		delete(pending, key)
		if scope.Kind == "canonical" {
			if !strings.HasPrefix(d.TargetScope, scope.Family+":") {
				return domain.Invalid("cutover cannot change canonical scope family")
			}
			local := cutoverIDKey{scope.SourceID, d.TargetScope}
			if previous := canonical[local]; previous != "" && previous != scope.LocalKey {
				return domain.Invalid("cutover cannot collapse distinct local scopes")
			}
			canonical[local] = scope.LocalKey
		} else if scope.Family == "project" && !strings.HasPrefix(d.TargetScope, "project:") {
			return domain.Invalid("cutover project origin requires a project mapping")
		}
		aliasKey := cutoverScopeKey{aliases[scope.SourceID], scope.Kind, scope.LocalKey}
		if previous := targets[aliasKey]; previous != "" && previous != d.TargetScope {
			return domain.Invalid("duplicate source scope mappings disagree")
		}
		targets[aliasKey], m.Scopes[key] = d.TargetScope, d.TargetScope
		m.Decisions.Scopes = append(m.Decisions.Scopes, d)
	}
	return nil
}

func resolveCutoverIDs(ctx context.Context, expected []cutoverIDKey, proposed []cutoverIDDecision, aliases map[string]string) (map[cutoverIDKey]string, []cutoverIDDecision, error) {
	bad := func() (map[cutoverIDKey]string, []cutoverIDDecision, error) {
		return nil, nil, domain.Invalid("invalid or incomplete cutover identity mapping")
	}
	if len(proposed) != len(expected) {
		return bad()
	}
	pending := map[cutoverIDKey]cutoverIDDecision{}
	for _, d := range proposed {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		key := cutoverIDKey{d.SourceID, d.LocalID}
		if domain.ValidateID(d.SourceID) != nil || domain.ValidateID(d.LocalID) != nil || !canonicalCutoverID(d.TargetID) || pending[key].SourceID != "" {
			return bad()
		}
		pending[key] = d
	}
	result, representatives, owners := map[cutoverIDKey]string{}, map[cutoverIDKey]string{}, map[string]cutoverIDKey{}
	var ordered []cutoverIDDecision
	for _, key := range expected {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		d, ok := pending[key]
		if !ok {
			return bad()
		}
		delete(pending, key)
		representative := cutoverIDKey{aliases[key.SourceID], key.LocalID}
		if previous := representatives[representative]; previous != "" && previous != d.TargetID {
			return bad()
		}
		if owner, exists := owners[d.TargetID]; exists && owner != representative {
			return bad()
		}
		representatives[representative], owners[d.TargetID], result[key] = d.TargetID, representative, d.TargetID
		ordered = append(ordered, d)
	}
	return result, ordered, nil
}

func (m *cutoverIdentityMapping) resolveGenerations(ctx context.Context, proposed []cutoverGenerationDecision) error {
	bad := func() error { return domain.Invalid("invalid or incomplete cutover generation mapping") }
	if len(proposed) != len(m.Plan.Generations) {
		return bad()
	}
	pending := map[cutoverGenerationKey]cutoverGenerationDecision{}
	for _, d := range proposed {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := cutoverGenerationKey{d.SourceID, d.LocalID}
		if domain.ValidateID(d.SourceID) != nil || d.LocalID < 1 || d.TargetID < 1 || !slices.Contains([]string{"active", "building", "retired"}, d.TargetStatus) || pending[key].SourceID != "" {
			return bad()
		}
		pending[key] = d
	}
	byIdentity := map[string]cutoverGenerationDecision{}
	byTarget := map[int64]string{}
	byStatus := map[string]int64{}
	for _, g := range m.Plan.Generations {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := cutoverGenerationKey{g.SourceID, g.LocalID}
		d, ok := pending[key]
		if !ok {
			return bad()
		}
		delete(pending, key)
		if previous, exists := byIdentity[g.IdentityKey]; exists && (previous.TargetID != d.TargetID || previous.TargetStatus != d.TargetStatus) {
			return bad()
		}
		if previous := byTarget[d.TargetID]; previous != "" && previous != g.IdentityKey {
			return bad()
		}
		if d.TargetStatus != "retired" {
			if previous := byStatus[d.TargetStatus]; previous != 0 && previous != d.TargetID {
				return bad()
			}
			byStatus[d.TargetStatus] = d.TargetID
		}
		byIdentity[g.IdentityKey], byTarget[d.TargetID] = d, g.IdentityKey
		m.Generations[key] = d
		m.Decisions.Generations = append(m.Decisions.Generations, d)
	}
	return nil
}

// Preserve raw source spellings as evidence, but make new UUID identities
// canonical so case variants cannot evade target uniqueness checks.
func canonicalCutoverID(id string) bool {
	return domain.ValidateID(id) == nil && id == strings.ToLower(id)
}
