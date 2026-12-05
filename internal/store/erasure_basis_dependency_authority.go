package store

import "context"

// Scalar routes supplement, never certify, the full typed/JSON authority read
// surface. The authenticated historical policy_state range stays base-owned.
var erasureBasisAuthorityScalarQueries = []erasureBasisInverseQuery{
	{input: "core_metadata", output: "scopes", predicate: "scope_key='global'"},
	{input: "core_metadata", output: "legacy_scope_bindings", predicate: "physical_scope='global'"},
	{input: "scopes", output: "legacy_scope_bindings", predicate: "physical_scope=?", parts: []int{0}},
	{input: "legacy_scope_bindings", output: "scopes", predicate: "scope_key=?", parts: []int{0}},
	{input: "scope_registry", output: "legacy_scope_bindings", index: "erasure_basis_legacy_canonical", predicate: "scope_id=?", parts: []int{0}},
	{input: "scope_registry", output: "scopes", predicate: "scope_key=?", parts: []int{0}},
	{input: "scope_registry", output: "scopes", predicate: "scope_key='global' AND ?=(SELECT 'user:'||core_id FROM core_metadata WHERE singleton=1)", parts: []int{0}},
	{input: "scope_registry", output: "project_registry", predicate: "project_id=substr(?,9) AND substr(?,1,8)='project:'", parts: []int{0, 0}},
	{input: "scope_registry", output: "client_grants", index: "erasure_basis_grants_scope", predicate: "project_scope=?", parts: []int{0}},
	// MAX(revision) is a dependency even when the inserted event is not the
	// configuration's current or previous revision. The receiver is a singleton.
	{input: "authorization_events", output: "authorization_config", predicate: "singleton=1"},
	{input: "authorization_events", output: "authorization_events", predicate: "revision=?+1 AND ?<9223372036854775807", parts: []int{0, 0}},
	{input: "authorization_events", output: "client_grants", index: "erasure_basis_grants_policy", predicate: "policy_revision=?", parts: []int{0}},
	{input: "client_grants", output: "client_grant_events", predicate: "grant_id=?", parts: []int{0}},
	{input: "client_grant_events", output: "client_grants", predicate: "grant_id=?", parts: []int{0}},
	{input: "client_grants", output: "client_attribution", index: "erasure_basis_attribution_grant", predicate: "grant_id=?", parts: []int{0}},
	{input: "client_grant_events", output: "client_attribution", index: "erasure_basis_attribution_grant", predicate: "grant_id=?", parts: []int{0}},
	{input: "intake_events", output: "client_attribution", predicate: "receipt_id=?", parts: []int{0}},
}

func erasureBasisAuthorityReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisGrantReadGraph()
	for _, query := range erasureBasisAuthorityScalarQueries {
		graph[query.input] = append(graph[query.input], query)
	}
	return graph
}

func erasureBasisAuthorityInput(family string) bool {
	switch family {
	case "core_metadata", "scopes", "legacy_scope_bindings", "scope_registry", "authorization_events", "client_grants", "client_grant_events", "intake_events":
		return true
	}
	return false
}

// Only authorization_config is a leaf: native consumers of policy content
// read the immutable event, not the mutable head row. All other completeness
// bits and selectors are preserved. Inputs missing from the base refuse.
func erasureBasisComposeAuthorityRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, queries := range erasureBasisAuthorityReadGraph() {
		for _, query := range queries {
			if _, ok := out[query.output]; !ok {
				return nil, errErasureBasisDependencyUncovered
			}
		}
	}
	for _, family := range []string{"core_metadata", "scopes", "legacy_scope_bindings", "scope_registry", "authorization_events", "client_grants", "client_grant_events", "intake_events"} {
		rule, ok := out[family]
		if !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.selectors = append(rule.selectors, erasureBasisAuthorityReadDependents)
		out[family] = rule
	}
	rule, ok := out["authorization_config"]
	if !ok {
		return nil, errErasureBasisDependencyUncovered
	}
	rule.complete = true
	out["authorization_config"] = rule
	return out, nil
}

func erasureBasisAuthorityReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisAuthorityInput(id.family) {
		return errErasureBasisDependencyUncovered
	}
	// These native audit identities are immutable. Final-only lookup is not
	// a substitute for recovering a forbidden old revision/key image.
	for _, mutation := range p.observer.rows {
		if (mutation.Family == "authorization_events" || mutation.Family == "client_grant_events") && mutation.OldKey != "" {
			return errErasureBasisDependencyUncovered
		}
	}

	graph := erasureBasisAuthorityReadGraph()
	queue := make([]erasureBasisPublicationIdentity, 0)
	seen := make(map[string]bool)
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, next.family, next.key); err != nil {
			return err
		}
		key := next.family + "\x00" + next.key
		if seen[key] {
			return nil
		}
		// Charge fixed queue/map/vector overhead as well as retained PK bytes.
		cost := int64(192 + len(key))
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(cost); err != nil {
			return err
		}
		seen[key] = true
		queue = append(queue, next)
		return nil
	}
	if err := add(id); err != nil {
		return err
	}
	for n := 0; n < len(queue); n++ {
		current := queue[n]
		if n != 0 {
			if err := emit(current); err != nil {
				return err
			}
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, current.family, current.key)
		if err != nil {
			return err
		}
		for _, query := range graph[current.family] {
			args := make([]any, len(query.parts))
			for i, part := range query.parts {
				if part < 0 || part >= len(parts) {
					return errErasureBasisDependencyUncovered
				}
				args[i] = parts[part]
			}
			if err := erasureBasisAuthorityBudgetQuery(p, scope, query, args, add); err != nil {
				return err
			}
		}
	}
	return p.ctx.Err()
}

// Called by an already enrolled transaction owner after its real native writer;
// this wrapper creates neither enrollment nor an alternate admission decision.
func (p *erasureBasisPublication) publishAuthorityChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeAuthorityRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

// The scalar inverse cursor bounds one live scan/key image independently of
// its cumulative output-byte limit. Reserve its actual maximum scratch while
// callbacks retain frontier identities; the cursor closes before release.
// Keep this formula synchronized with dependencyNativeInverseRows. If that
// helper itself adopts the ledger, remove this outer reservation together.
func erasureBasisAuthorityBudgetQuery(p *erasureBasisPublication, scope *erasureBasisDependencyScope, query erasureBasisInverseQuery, args []any, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisDependencyBudgetRows(p, scope, query, args, query.output, emit)
}

func erasureBasisDependencyBudgetRows(p *erasureBasisPublication, scope *erasureBasisDependencyScope, query erasureBasisInverseQuery, args []any, source string, emit func(erasureBasisPublicationIdentity) error) error {
	registry, err := erasureBasisNativeRegistry(p.ctx)
	if err != nil {
		return err
	}
	columns, ok := registry[query.output]
	if !ok || len(columns) == 0 || len(columns) > 64 {
		return errErasureBasisDependencyUncovered
	}
	available := scope.remaining()
	fixed := int64(512 + 96*(len(columns)+1) + len(query.output))
	if available <= fixed {
		return errErasureBasisMutationBudget
	}
	rawLimit := (available - fixed) / 16
	if rawLimit > 2048 {
		rawLimit = 2048
	}
	if rawLimit < 8 {
		return errErasureBasisMutationBudget
	}
	scratch := fixed + 16*rawLimit
	if err := scope.charge(scratch); err != nil {
		return err
	}
	defer scope.release(scratch)
	publication, observer := *p, *p.observer
	publication.observer = &observer
	// The query's cumulative emitted-key limit is independent of its bounded
	// single-row scratch. Callbacks still charge the shared live frontier.
	observer.maxBytes = int(available)
	return publication.dependencyNativeInverseRows(query, args, source, emit)
}
