package store

import "database/sql"

// This closed composition retains the CP/Solo/restore selectors installed by
// the production aggregate. The certificate is specific to this composition:
// CP missing-payload/embedded seals, Solo absent objects, Episode copies and
// restore receipt consumers must remain installed alongside the ledger cohort.
func erasureBasisProductionLedgerRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionDependencyRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "erasure_atom_roots", "erasure_edges", "erasure_authorities", "erasure_objects", "erasure_receipts":
			rule.selectors = append(rule.selectors, erasureBasisLedgerCohortDependents)
		}
		// 038/062 forbid UPDATE/DELETE on these closure rows. Their only
		// downstream native capture is the receipt equation. Late INSERT is
		// rejected after sealing, so an old routing address cannot disappear.
		switch family {
		case "erasure_atom_roots", "erasure_edges", "erasure_authorities":
			rule.complete = true
		case "erasure_objects", "erasure_receipts":
			// 038/061 prohibit parent UPDATE/DELETE. At an accepted prior cut,
			// foreign keys prohibit dangling marker/copy parents, so a new
			// parent cannot change an old marker's authentication equation.
			// CP and Solo also read absent objects without a marker: their
			// typed inverse selectors above deliberately do not require an
			// existing object row. Children inserted in this transaction are
			// observed separately; their own rules must also be complete.
			rule.complete = true
		case "erasure_gc":
			// GC consumers read existence, not progress columns (history,
			// temporal, structured). INSERT precedes the receipt; every marker
			// has an immediate receipt FK. Allowed UPDATE preserves receipt_id
			// and presence, DELETE is forbidden. Existing Episode routing is
			// retained, including its stricter conservative recapture.
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err = erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

// This inverse is valid for old and final receipt cohorts, including a key
// reached indirectly from an existing GC row. It never requires that a derived
// identity be an observed INSERT and never invents an independent fact source.
func erasureBasisLedgerCohortDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	queue := []erasureBasisPublicationIdentity{}
	seen := map[string]bool{}
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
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
	query := func(output, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: output, predicate: predicate}, args, add)
	}
	switch id.family {
	case "erasure_atom_roots", "erasure_edges", "erasure_authorities", "erasure_objects":
		if err = query("erasure_receipts", "receipt_id=?", parts[0]); err != nil {
			return err
		}
	case "erasure_receipts":
		var receipt string
		err = p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN length(CAST(receipt_id AS BLOB))=36 THEN receipt_id END FROM erasure_receipts WHERE sequence=?`, parts[0]).Scan(&receipt)
		if err == sql.ErrNoRows {
			return p.ctx.Err()
		}
		if err != nil {
			return err
		}
		for _, family := range []string{"erasure_atom_roots", "erasure_source_roots", "erasure_working_context_roots", "erasure_procedure_roots", "erasure_objects", "erasure_edges", "erasure_authorities", "erasure_gc"} {
			if err = query(family, "receipt_id=?", receipt); err != nil {
				return err
			}
		}
	default:
		return errErasureBasisDependencyUncovered
	}
	// Native cursors are all closed before the downstream callback may capture.
	for _, next := range queue {
		if err = emit(next); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
