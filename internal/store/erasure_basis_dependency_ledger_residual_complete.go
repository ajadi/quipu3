package store

// This closed constructor requires the reviewed aggregate, ledger-v2 and Solo
// compositions. It preserves their selectors; it is not a standalone certificate
// for an arbitrary caller-supplied registry.
func erasureBasisProductionLedgerResidualRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionLedgerRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	base, err = erasureBasisComposeSoloRegistry(base)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "erasure_source_roots", "erasure_payload_redactions":
			rule.selectors = append(rule.selectors, erasureBasisLedgerResidualDependents)
			rule.complete = true
		case "erasure_restore_audits", "erasure_restore_history", "erasure_restore_roots", "erasure_restore_closures":
			// 054 forbids UPDATE/DELETE, including routing-address changes.
			// 082 installs audit/history successor and whole restore cohort
			// inverses. 083 installs the external core and receipt inputs.
			// There are no other native consumers of these four families.
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err = erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

// Source roots are immutable receipt equation inputs (038). Payload markers
// are immutable (046); consumers probe the typed address even before its first
// marker exists. Never require a positive retained relation for that probe.
func erasureBasisLedgerResidualDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	for _, mutation := range p.observer.rows {
		if mutation.Family == id.family && mutation.OldKey != "" {
			return errErasureBasisDependencyUncovered
		}
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	queue := []erasureBasisPublicationIdentity{}
	seen := map[erasureBasisPublicationIdentity]bool{}
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if seen[next] {
			return nil
		}
		cost := 192 + len(next.family) + 1 + len(next.key)
		if len(queue) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		seen[next] = true
		queue = append(queue, next)
		return nil
	}
	query := func(output, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: output, predicate: predicate}, args, add)
	}
	switch id.family {
	case "erasure_source_roots":
		err = query("erasure_receipts", "receipt_id=?", parts[0])
	case "erasure_payload_redactions":
		kind, ok := parts[0].(string)
		if !ok {
			return errErasureBasisSource
		}
		switch kind {
		case "source":
			if parts[2] != int64(1) {
				return errErasureBasisSource
			}
			if err = query("intake_events", "receipt_id=?", parts[1]); err == nil {
				err = query("state_intake_identities", "receipt_id=?", parts[1])
			}
		case "evidence":
			if parts[2] != int64(1) {
				return errErasureBasisSource
			}
			err = query("evidence_records", "evidence_id=?", parts[1])
		case "assertion":
			err = query("assertion_versions", "assertion_id=? AND version=?", parts[1], parts[2])
		default:
			return errErasureBasisSource
		}
	default:
		return errErasureBasisDependencyUncovered
	}
	if err != nil {
		return err
	}
	// All native cursors and the cumulative frontier budget finish before any
	// callback can hydrate a fact or observe an accepted prefix.
	if err = p.ctx.Err(); err != nil {
		return err
	}
	for _, next := range queue {
		if err = emit(next); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
