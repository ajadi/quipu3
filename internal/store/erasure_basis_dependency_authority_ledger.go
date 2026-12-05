package store

// These are inverses of erasureBasisLedgerRestore's real native reads, not
// foreign-key guesses. Subqueries select one immutable row by its native PK.
// Audit cohort validation reads history/closures; history validation reads roots.
var erasureBasisAuthorityLedgerQueries = []erasureBasisInverseQuery{
	{input: "authorization_events", output: "erasure_restore_audits", index: "erasure_basis_restore_authorization", predicate: "authorization_revision=?", parts: []int{0}},
	{input: "erasure_restore_audits", output: "erasure_restore_audits", predicate: "ordinal=?+1 AND ?<9223372036854775807", parts: []int{0, 0}},
	{input: "erasure_restore_audits", output: "erasure_restore_history", index: "erasure_basis_restore_history_audit", predicate: "audit_id=(SELECT audit_id FROM erasure_restore_audits WHERE ordinal=?)", parts: []int{0}},
	{input: "erasure_restore_audits", output: "erasure_restore_closures", index: "erasure_basis_restore_closure_audit", predicate: "audit_id=(SELECT audit_id FROM erasure_restore_audits WHERE ordinal=?)", parts: []int{0}},
	{input: "erasure_restore_history", output: "erasure_restore_history", predicate: "sequence=?+1 AND ?<9223372036854775807", parts: []int{0, 0}},
	{input: "erasure_restore_history", output: "erasure_restore_audits", index: "erasure_basis_restore_head", predicate: "head_sequence=?", parts: []int{0}},
	{input: "erasure_restore_history", output: "erasure_restore_audits", predicate: "audit_id=(SELECT audit_id FROM erasure_restore_history WHERE sequence=?)", parts: []int{0}},
	{input: "erasure_restore_history", output: "erasure_restore_roots", index: "erasure_basis_restore_root_history", predicate: "history_sequence=?", parts: []int{0}},
	{input: "erasure_restore_history", output: "erasure_restore_closures", predicate: "history_sequence=?", parts: []int{0}},
	{input: "erasure_restore_roots", output: "erasure_restore_history", predicate: "sequence=(SELECT history_sequence FROM erasure_restore_roots WHERE target_kind=? AND target_id=?)", parts: []int{0, 1}},
	{input: "erasure_restore_closures", output: "erasure_restore_audits", predicate: "audit_id=(SELECT audit_id FROM erasure_restore_closures WHERE history_sequence=?)", parts: []int{0}},
}

func erasureBasisAuthorityLedgerInput(family string) bool {
	switch family {
	case "authorization_events", "erasure_restore_audits", "erasure_restore_history", "erasure_restore_roots", "erasure_restore_closures":
		return true
	}
	return false
}

func erasureBasisAuthorityLedgerGraph() map[string][]erasureBasisInverseQuery {
	// Follow the whole final-scope authority successor/grant graph in this same
	// traversal. An intermediate unchanged image must not terminate the closure.
	graph := erasureBasisAuthorityReadGraph()
	for _, query := range erasureBasisAuthorityLedgerQueries {
		graph[query.input] = append(graph[query.input], query)
	}
	return graph
}

// Compose after 080. No complete bit is promoted: other ledger/native reader
// consumers and the full writer matrix remain independently required.
func erasureBasisComposeAuthorityLedgerRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, queries := range erasureBasisAuthorityLedgerGraph() {
		for _, query := range queries {
			if _, ok := out[query.output]; !ok {
				return nil, errErasureBasisDependencyUncovered
			}
		}
	}
	for _, family := range []string{"authorization_events", "erasure_restore_audits", "erasure_restore_history", "erasure_restore_roots", "erasure_restore_closures"} {
		rule, ok := out[family]
		if !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.selectors = append(rule.selectors, erasureBasisAuthorityLedgerDependents)
		out[family] = rule
	}
	return out, nil
}

func erasureBasisAuthorityLedgerDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisAuthorityLedgerInput(id.family) {
		return errErasureBasisDependencyUncovered
	}
	for _, mutation := range p.observer.rows {
		if (erasureBasisAuthorityLedgerInput(mutation.Family) || mutation.Family == "client_grant_events") && mutation.OldKey != "" {
			// These native rows are immutable. Never silently use a final image
			// to stand in for an unavailable forbidden UPDATE/DELETE image.
			return errErasureBasisDependencyUncovered
		}
	}
	graph := erasureBasisAuthorityLedgerGraph()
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
	// No downstream capture/hydration begins until every indexed cursor closes
	// and the shared frontier has fit. No prefix is emitted on budget failure.
	for _, next := range queue[1:] {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if err := emit(next); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
