package store

// History is a closed, conservative cohort. It deliberately does not narrow by
// final JSON membership: that would lose removed references and negative reads.
// This draft adds routes only; it does not certify any input family complete.
var erasureBasisHistoryInverseFamilies = []string{
	"contradiction_commands", "contradiction_participant_events",
	"supersession_commands", "supersession_history_captures",
	"supersession_history_record_sets", "supersession_history_records",
	"supersession_history_references", "supersession_participant_events",
}

func erasureBasisHistoryInverseInput(family string) bool {
	for _, history := range erasureBasisHistoryInverseFamilies {
		if history == family {
			return true
		}
	}
	switch family {
	case "atoms", "events", "supersession_temporal_compositions",
		"erasure_history_redactions", "erasure_receipts", "erasure_objects",
		"erasure_history_copies", "erasure_gc":
		return true
	}
	return false
}

func erasureBasisProductionHistoryInverseRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionScopeRegistryRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisHistoryInverseInput(family) {
			inherited := rule.selectors
			rule.selectors = []erasureBasisDependencySelector{func(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
				if p == nil || p.ctx != guards.ctx || p.exec != guards.exec {
					return errErasureBasisDependencyUncovered
				}
				if err := guards.live(); err != nil {
					return err
				}
				if err := policy.charge(0, 0); err != nil {
					return err
				}
				return erasureBasisHistoryInverseCollect(p, id, inherited, emit)
			}}
		}
		// Preserve predecessor completeness byte-for-byte. History8 also has
		// consumers outside this adapter; F2 Temporal7 is not implemented here.
		out[family] = rule
	}
	return out, guards.ctx.Err()
}

func erasureBasisHistoryInverseDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisHistoryInverseCollect(p, id, nil, emit)
}

func erasureBasisHistoryInverseCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisHistoryInverseInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	scope := p.dependencyScope()
	defer scope.close()
	charge := scope.charge
	var frontier, history []erasureBasisPublicationIdentity
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	if err := charge(int64(256 + len(root.family) + len(root.key))); err != nil {
		return err
	}
	add := func(id erasureBasisPublicationIdentity) error {
		if _, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key); err != nil {
			return err
		}
		key := id.family + "\x00" + id.key
		if seen[key] {
			return nil
		}
		if len(seen) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := charge(int64(256 + len(key))); err != nil {
			return err
		}
		seen[key] = true
		id.inserted = false
		frontier = append(frontier, id)
		return nil
	}
	// Buffer even inherited emissions: malformed late tuples must not leak an
	// apparently authenticated earlier dependent through the composed selector.
	for _, selector := range inherited {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		nestedErr := scope.inherit(selector, root, add)
		if nestedErr != nil {
			return nestedErr
		}
	}
	for _, family := range erasureBasisHistoryInverseFamilies {
		// Scalar/key cursor scratch and callback-retained identities overlap.
		scratch := scope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := charge(scratch); err != nil {
			return err
		}
		cursorPublication, cursorObserver := *p, *p.observer
		cursorPublication.observer = &cursorObserver
		cursorObserver.maxBytes = int(scratch)
		cursorErr := cursorPublication.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: family, predicate: "1"}, nil, func(id erasureBasisPublicationIdentity) error {
			if len(history) >= p.observer.maxRows {
				return errErasureBasisMutationBudget
			}
			if err := charge(int64(128 + len(id.family) + len(id.key))); err != nil {
				return err
			}
			history = append(history, id)
			return add(id)
		})
		scope.release(scratch)
		if cursorErr != nil {
			return cursorErr
		}
	}
	// All native PK cursors have exhausted and closed. Admit repeated native
	// parent/request/witness decoding BEFORE any payload is copied. Scalar SUM
	// remains in SQLite; malformed or oversized text fails before hydration.
	var payloadBytes int64
	for _, payload := range [][2]string{{"contradiction_commands", "request"}, {"supersession_commands", "request"}, {"supersession_history_captures", "witness"}, {"supersession_history_records", "record"}} {
		var size, invalid int64
		q := "SELECT coalesce(sum(length(CAST(" + payload[1] + " AS BLOB))),0),coalesce(sum(CASE WHEN typeof(" + payload[1] + ")='text' AND length(CAST(" + payload[1] + " AS BLOB)) BETWEEN 2 AND 65536 THEN 0 ELSE 1 END),0) FROM " + payload[0]
		if err := p.exec.QueryRowContext(p.ctx, q).Scan(&size, &invalid); err != nil {
			return err
		}
		if invalid != 0 || size < 0 {
			return errErasureBasisHistory
		}
		if size > int64(p.observer.maxBytes)-payloadBytes {
			return errErasureBasisMutationBudget
		}
		payloadBytes += size
	}
	n := int64(len(history))
	limit := int64(p.observer.maxBytes)
	// Charge has already established a positive limit. Bound n before adding,
	// then bound copies before constructing either multiplied coefficient.
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	copies := n + 1
	if copies > limit/8192 {
		return errErasureBasisMutationBudget
	}
	// Division before multiplication prevents integer wrap. The bound charges
	// all cohort payloads for each native capture, including repeated parent
	// reads and SQLite typed reference-view evaluation; fixed scalar scratch is
	// charged for the same repeated cohort. This is intentionally conservative.
	for _, term := range [][2]int64{{payloadBytes, 16 * copies}, {8192 * copies, copies}} {
		remaining := scope.remaining()
		if term[1] <= 0 || term[0] > remaining/term[1] {
			return errErasureBasisMutationBudget
		}
		if err := charge(term[0] * term[1]); err != nil {
			return err
		}
	}
	for _, id := range history {
		// Reuse the actual native reader, not unauthenticated JSON extraction.
		// It authenticates request fingerprint, participant role, witnesses,
		// record headers, typed object/revision references and retained GC seals.
		if _, err := captureErasureBasisHistoryUsing(p.ctx, p.exec, id.family, id.key); err != nil {
			return err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	for _, id := range frontier {
		if err := emit(id); err != nil {
			return err
		}
	}
	return nil
}
