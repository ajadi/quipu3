package store

// Whole native PK cohorts deliberately retain negative and old-address reads.
// This adapter closes incoming reads of Context/Procedure8 and their native seals/roots.
// Unrelated families retain their predecessor completeness status.
var erasureBasisCPCompleteFamilies = []string{
	"working_context_records", "working_context_versions", "working_context_commands", "working_context_dependencies",
	"procedure_records", "procedure_versions", "procedure_commands", "procedure_dependencies",
	"erasure_working_context_redactions", "erasure_procedure_redactions", "erasure_working_context_roots", "erasure_procedure_roots",
}

func erasureBasisCPCompleteInput(family string) bool {
	for _, own := range erasureBasisCPCompleteFamilies {
		if own == family {
			return true
		}
	}
	switch family {
	case "scope_registry", "knowledge_versions", "assertion_versions", "evidence_records",
		"events", "state_effects", "state_intake_identities", "knowledge_selections", "selection_events", "usage_outcomes",
		"episodes", "episode_entries", "episode_commands", "procedure_environment_commands", "erasure_receipts", "erasure_objects":
		return true
	}

	return false
}

func erasureBasisProductionCPCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionTemporalCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisCPCompleteInput(family) {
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
				return erasureBasisCPCompleteCollect(p, id, inherited, emit)
			}}
		}
		// Only CP8 is promoted: native CP and root/seal readers are authenticated
		// below; the inherited exact Solo historical-version inverse remains.
		if _, suffix, ok := erasureBasisCPFamily(family); ok && (suffix == "records" || suffix == "versions" || suffix == "commands" || suffix == "dependencies") {
			rule.complete = true
		}
		out[family] = rule
	}
	return out, guards.ctx.Err()
}

func erasureBasisCPCompleteDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisCPCompleteCollect(p, id, nil, emit)
}

func erasureBasisCPCompleteCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisCPCompleteInput(root.family) {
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
	for _, family := range erasureBasisCPCompleteFamilies {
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
	// Scalar-length preflight precedes native JSON hydration. Reserve repeated
	// full histories and dependency arrays, including Procedure roots' version read.
	var payloadBytes int64
	for _, prefix := range []string{"working_context", "procedure"} {
		for _, body := range []struct {
			suffix, column string
			maximum        int64
		}{
			{"records", "memberships", 32768}, {"records", "history_sha256", 32768},
			{"versions", "payload", 32768}, {"versions", "payload_sha256", 64},
			{"commands", "payload", 32768}, {"commands", "principal", 1024}, {"commands", "command_id", 1024}, {"commands", "command_fingerprint", 1024},
			{"dependencies", "dependency_kind", 1024}, {"dependencies", "dependency_id", 1024},
		} {
			var size, bad int64
			q := "SELECT coalesce(sum(length(CAST(" + body.column + " AS BLOB))),0),coalesce(sum(CASE WHEN typeof(" + body.column + ")='text' AND length(CAST(" + body.column + " AS BLOB))<=? THEN 0 ELSE 1 END),0) FROM " + prefix + "_" + body.suffix
			if err := p.exec.QueryRowContext(p.ctx, q, body.maximum).Scan(&size, &bad); err != nil {
				return err
			}
			if bad != 0 || size < 0 {
				return errErasureBasisContextProcedure
			}
			if size > int64(p.observer.maxBytes)-payloadBytes {
				return errErasureBasisMutationBudget
			}
			payloadBytes += size
		}
	}
	n, limit := int64(len(cohort)), int64(p.observer.maxBytes)
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	copies := n + 1
	if copies > limit/65536 {
		return errErasureBasisMutationBudget
	}
	// Each CP head walks <=N versions, and each version <=N dependencies.
	// Reserve 64 copies of the aggregate native text per retained row and bounded
	// scalar edge/seal/environment scratch. Check divisions before multiplication.
	for _, term := range [][2]int64{{payloadBytes, 64 * copies}, {65536 * copies, copies}} {
		remaining := scope.remaining()
		if term[1] <= 0 || term[0] > remaining/term[1] {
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
