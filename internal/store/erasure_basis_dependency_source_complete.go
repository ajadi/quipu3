package store

// Source6's native consumers are inherited from SourceInverse, Memory,
// Representation, Knowledge, Selection, CP, Temporal, Usage and Solo. Ledger
// additionally reads the first assertion version while recording only the
// expected-version relation; discover the actual native root cohort even for
// missing or old source addresses. Payload seals retain their live scrub check.
var erasureBasisSourceCompleteFamilies = []string{
	"intake_events", "evidence_records", "assertions", "assertion_versions",
	"client_attribution", "intake_outbox",
}

func erasureBasisSourceLedgerIncomingInput(family string) bool {
	for _, own := range erasureBasisSourceCompleteFamilies {
		if own == family {
			return true
		}
	}
	return false
}

func erasureBasisProductionSourceLedgerIncomingRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionUsageCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisSourceLedgerIncomingInput(family) {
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
				return erasureBasisSourceLedgerIncomingCollect(p, id, inherited, emit)
			}}
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
func erasureBasisSourceLedgerIncomingDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisSourceLedgerIncomingCollect(p, id, nil, emit)
}

func erasureBasisSourceLedgerIncomingCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisSourceLedgerIncomingInput(root.family) {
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
		if err := scope.inherit(selector, root, add); err != nil {
			return err
		}
	}
	for _, family := range []string{"erasure_source_roots", "erasure_payload_redactions"} {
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
	// Both adapters hydrate fixed-size scalar metadata only: source-root IDs
	// (36 bytes), versions, payload marker IDs (256 byte maximum) and at most
	// four native relations. Reserve each capture's complete transient image
	// before invoking it; no source payload or receipt closure is hydrated.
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
// wrapper validates both Ledger cohorts and every inherited selector before
// emitting any identity. This certificate never enrolls a native writer.
func erasureBasisProductionSourceCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionSourceLedgerIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisSourceLedgerIncomingInput(family) {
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
