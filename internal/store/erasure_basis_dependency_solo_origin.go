package store

// External native authorities consumed by Solo origin and redaction capture.
// This composes reader discovery only; it neither enrolls writers nor marks an
// entire ledger family complete. Historical and retained old-image selectors
// must still be composed at the verified publication boundary.
func erasureBasisSoloOriginReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisSoloRemainingReadGraph()
	graph["intake_events"] = []erasureBasisInverseQuery{{
		output: "solo_session_admissions", predicate: "origin_kind='intake' AND origin_id=?", parts: []int{0},
	}}
	graph["erasure_receipts"] = []erasureBasisInverseQuery{{
		output: "solo_payload_redactions", index: "erasure_basis_solo_redaction_receipt",
		predicate: "receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?)", parts: []int{0},
	}}
	// The typed changed key retains payload identity even before a marker exists.
	// Do not join the changed object away or treat other object kinds/revisions
	// as payloads. Both present and absent markers reach their payload readers.
	graph["erasure_objects"] = []erasureBasisInverseQuery{{
		output: "solo_payloads", predicate: "payload_id=? AND ?='solo_payload' AND ?=1", parts: []int{2, 1, 3},
	}}
	return graph
}

func erasureBasisSoloOriginReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisSoloOriginReadGraph()
	if _, ok := graph[id.family]; !ok {
		return errErasureBasisDependencyUncovered
	}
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
