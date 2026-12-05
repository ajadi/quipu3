package store

// HistoryInverse already covers all eight history readers. TemporalInverse
// preserves its native incoming command/capture/participant equations. This
// final incoming route adds every authentic receipt-wide History Ledger seal,
// without choosing consumers from the final root image or the first owner.
func erasureBasisHistoryIncomingInput(family string) bool {
	for _, own := range erasureBasisHistoryInverseFamilies {
		if own == family {
			return true
		}
	}
	return false
}

func erasureBasisProductionHistoryIncomingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionConsolidationCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisHistoryIncomingInput(family) {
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
				return erasureBasisHistoryIncomingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
func erasureBasisHistoryIncomingDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisHistoryIncomingCollect(p, id, nil, emit)
}

func erasureBasisHistoryIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisHistoryIncomingInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	scope := p.dependencyScope()
	defer scope.close()
	charge := scope.charge
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	var frontier, cohort []erasureBasisPublicationIdentity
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
	for _, selector := range inherited {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		err := scope.inherit(selector, root, add)
		if err != nil {
			return err
		}
	}
	for _, family := range []string{"erasure_history_redactions"} {
		remainingRows := p.observer.maxRows - len(seen)
		if cohortRemaining := p.observer.maxRows - len(cohort); cohortRemaining < remainingRows {
			remainingRows = cohortRemaining
		}
		if remainingRows == 0 {
			var present bool
			// Closed family literal; bounded scalar exhaustion probe, no hydration.
			if err := p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM "`+family+`" LIMIT 1)`).Scan(&present); err != nil {
				return err
			}
			if present {
				return errErasureBasisMutationBudget
			}
			continue
		}
		// Keep scalar cursor/scan/key scratch reserved while callbacks retain
		// cohort and inherited/frontier bytes. Release only after cursor close.
		scratch := scope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := charge(scratch); err != nil {
			return err
		}
		copyPublication, copyObserver := *p, *p.observer
		copyPublication.observer = &copyObserver
		copyObserver.maxRows, copyObserver.maxBytes = remainingRows, int(scratch)
		err := copyPublication.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: family, predicate: "1"}, nil, func(id erasureBasisPublicationIdentity) error {
			if len(cohort) >= p.observer.maxRows {
				return errErasureBasisMutationBudget
			}
			if err := charge(int64(128 + len(id.family) + len(id.key))); err != nil {
				return err
			}
			cohort = append(cohort, id)
			return add(id)
		})
		scope.release(scratch)
		if err != nil {
			return err
		}
	}
	// Ledger's worker.verify materializes the receipt's copy view. Bound its
	// entire native metadata cohort before any capture, including copies with no
	// seal yet. No erased payload is hydrated by this verification equation.
	var copies, copyBytes, bad int64
	if err := p.exec.QueryRowContext(p.ctx, `SELECT count(*),coalesce(sum(length(CAST(receipt_id AS BLOB))+length(CAST(object_kind AS BLOB))+length(CAST(object_id AS BLOB))+length(CAST(copy_kind AS BLOB))+length(CAST(copy_id AS BLOB))+length(CAST(principal AS BLOB))+length(CAST(command_id AS BLOB))),0),coalesce(sum(CASE WHEN typeof(receipt_id)='text' AND typeof(object_kind)='text' AND typeof(object_id)='text' AND typeof(copy_kind)='text' AND typeof(copy_id)='text' AND typeof(principal)='text' AND typeof(command_id)='text' AND length(CAST(principal AS BLOB))<=65536 AND length(CAST(command_id AS BLOB))<=65536 AND length(receipt_id)<=36 AND length(object_kind)<=64 AND length(object_id)<=36 AND length(copy_kind)<=64 AND length(copy_id)<=36 THEN 0 ELSE 1 END),0) FROM erasure_history_copies`).Scan(&copies, &copyBytes, &bad); err != nil {
		return err
	}
	if bad != 0 || copies < 0 || copyBytes < 0 {
		return errErasureBasisLedger
	}
	if copies > int64(p.observer.maxRows) {
		return errErasureBasisMutationBudget
	}
	n, limit := int64(len(cohort)), int64(p.observer.maxBytes)
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	repeats := n + 1
	if repeats > limit/65536 {
		return errErasureBasisMutationBudget
	}
	// Repeated native view metadata plus fact/relations scratch; divisions precede
	// multiplication. Cursor and nested selector reservations above are separate.
	for _, term := range [][2]int64{{copyBytes, 16 * repeats}, {65536 * repeats, repeats}} {
		if term[1] <= 0 || term[0] > scope.remaining()/term[1] {
			return errErasureBasisMutationBudget
		}
		if err := charge(term[0] * term[1]); err != nil {
			return err
		}
	}

	for _, id := range cohort {
		capture, ok := erasureBasisCaptureAdapter(id.family)
		if !ok || capture == nil {
			return errErasureBasisDependencyUncovered
		}
		if _, err := capture(p.ctx, p.exec, id.family, id.key); err != nil {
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
