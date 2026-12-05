package store

// Atom/event readers are inherited from Guard075, Atom, Memory, History,
// Temporal, CP, Embedding and Solo. Ledger additionally reads the live atom
// head while capturing an erasure_atom_roots receipt. Enumerate and validate
// that native cohort even when the supplied atom address is absent or old.
var erasureBasisAtomEventCompleteFamilies = []string{"atoms", "events"}

func erasureBasisAtomEventIncomingInput(family string) bool {
	for _, own := range erasureBasisAtomEventCompleteFamilies {
		if own == family {
			return true
		}
	}
	return false
}

func erasureBasisProductionAtomEventIncomingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSelectionCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisAtomEventIncomingInput(family) {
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
				return erasureBasisAtomEventIncomingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
func erasureBasisAtomEventIncomingDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisAtomEventIncomingCollect(p, id, nil, emit)
}

func erasureBasisAtomEventIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisAtomEventIncomingInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	scope := p.dependencyScope()
	defer scope.close()
	charge := scope.charge
	if err := charge(int64(256 + len(root.family) + len(root.key))); err != nil {
		return err
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	var frontier, cohort []erasureBasisPublicationIdentity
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
		// Descendants share the live ledger while callbacks grow this frontier.
		if err := scope.inherit(selector, root, add); err != nil {
			return err
		}
	}
	families := []string(nil)
	if root.family == "atoms" {
		families = []string{"erasure_atom_roots"}
	}
	for _, family := range families {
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
	// Ledger root capture reads only scalar IDs, revisions and two relations.
	// Reserve the complete transient capture before native validation.
	if int64(len(cohort)) > scope.remaining()/8192 {
		return errErasureBasisMutationBudget
	}
	if err := charge(int64(len(cohort)) * 8192); err != nil {
		return err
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

// The closed predecessor supplies all other real reader equations. The incoming
// wrapper validates the Ledger cohort and every inherited selector before
// emitting any identity. This certificate never enrolls a native writer.
func erasureBasisProductionAtomEventCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionAtomEventIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisAtomEventIncomingInput(family) {
			if rule.complete || len(rule.selectors) != 1 || rule.selectors[0] == nil {
				return nil, errErasureBasisDependencyUncovered
			}
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
