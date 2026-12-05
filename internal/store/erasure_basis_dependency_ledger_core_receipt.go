package store

// Exact restore-reader inverses supplement 082 without replacing receipt or
// authority selectors. Core and receipt rows cannot be updated or deleted by
// valid native writers; old images fail closed below.
var erasureBasisLedgerCoreReceiptQueries = []erasureBasisInverseQuery{
	{input: "core_metadata", output: "erasure_restore_audits", index: "erasure_basis_restore_audit_core", predicate: "core_id=(SELECT core_id FROM core_metadata WHERE singleton=?)", parts: []int{0}},
	{input: "core_metadata", output: "erasure_restore_history", index: "erasure_basis_restore_history_core", predicate: "core_id=(SELECT core_id FROM core_metadata WHERE singleton=?)", parts: []int{0}},
	// The closure validator joins the receipt by SEQUENCE, even if the receipt
	// tuple is invalid. Do not route solely by receipt_id from the final row.
	{input: "erasure_receipts", output: "erasure_restore_closures", predicate: "history_sequence=?", parts: []int{0}},
	// ReceiptLink also selects the native receipt through its unique receipt_id.
	{input: "erasure_receipts", output: "erasure_restore_closures", predicate: "receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?)", parts: []int{0}},
}

func erasureBasisLedgerCoreReceiptInput(family string) bool {
	switch family {
	case "core_metadata", "erasure_receipts":
		return true
	}
	return false
}

func erasureBasisLedgerCoreReceiptGraph() map[string][]erasureBasisInverseQuery {
	// Follow the whole final-scope authority successor/grant graph in this same
	// traversal. An intermediate unchanged image must not terminate the closure.
	graph := erasureBasisAuthorityLedgerGraph()
	for _, query := range erasureBasisLedgerCoreReceiptQueries {
		graph[query.input] = append(graph[query.input], query)
	}
	return graph
}

// Compose after 082. No complete bit is promoted: other ledger/native reader
// consumers and the full writer matrix remain independently required.
func erasureBasisComposeLedgerCoreReceiptRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, queries := range erasureBasisLedgerCoreReceiptGraph() {
		for _, query := range queries {
			if _, ok := out[query.output]; !ok {
				return nil, errErasureBasisDependencyUncovered
			}
		}
	}
	for _, family := range []string{"core_metadata", "erasure_receipts"} {
		rule, ok := out[family]
		if !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.selectors = append(rule.selectors, erasureBasisLedgerCoreReceiptDependents)
		out[family] = rule
	}
	return out, nil
}

func erasureBasisLedgerCoreReceiptDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisLedgerCoreReceiptInput(id.family) {
		return errErasureBasisDependencyUncovered
	}
	for _, mutation := range p.observer.rows {
		if (erasureBasisLedgerCoreReceiptInput(mutation.Family) || erasureBasisAuthorityLedgerInput(mutation.Family) || mutation.Family == "client_grant_events") && mutation.OldKey != "" {
			// These native rows are immutable. Never silently use a final image
			// to stand in for an unavailable forbidden UPDATE/DELETE image.
			return errErasureBasisDependencyUncovered
		}
	}
	graph := erasureBasisLedgerCoreReceiptGraph()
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
		cost := 192 + len(key)
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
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
