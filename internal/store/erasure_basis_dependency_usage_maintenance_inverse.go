package store

// Whole native PK cohorts deliberately retain negative and old-address reads.
// Physical schema-066 maintenance source indexes are enrolled through their
// maintenance_jobs owner, as required by erasureBasisProjectionForOwner.
var erasureBasisUsageMaintenanceInverseFamilies = []string{
	"usage_outcomes", "usage_outcome_dependencies", "erasure_usage_outcome_redactions", "maintenance_jobs",
}

func erasureBasisUsageMaintenanceInverseInput(family string) bool {
	for _, own := range erasureBasisUsageMaintenanceInverseFamilies {
		if own == family {
			return true
		}
	}
	switch family {
	case "atoms", "evidence_records", "selection_events", "knowledge_selections", "assertion_versions", "knowledge_versions", "temporal_frames",
		"erasure_operational_redactions", "erasure_receipts", "erasure_objects", "erasure_edges",
		"memory_policy_candidates", "memory_policy_effects", "state_effects", "state_projection", "state_retention_views":
		return true
	}
	return false
}

func erasureBasisProductionUsageMaintenanceInverseRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionKnowledgeOperationalIncomingRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisUsageMaintenanceInverseInput(family) {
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
				return erasureBasisUsageMaintenanceInverseCollect(p, id, inherited, emit)
			}}
		}
		// Other incoming consumers still control every completeness declaration.
		out[family] = rule
	}
	return out, guards.ctx.Err()
}

func erasureBasisUsageMaintenanceInverseDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisUsageMaintenanceInverseCollect(p, id, nil, emit)
}

func erasureBasisUsageMaintenanceInverseCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisUsageMaintenanceInverseInput(root.family) {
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
	for _, family := range erasureBasisUsageMaintenanceInverseFamilies {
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
	// Aggregate only native scalar lengths before body hydration. Authentication
	// remains with the real readers: canonical dependency digest, exact mandatory
	// Usage targets/order, canonical typed maintenance sources and first GC seal.
	var payloadBytes int64
	for _, body := range []struct {
		table, column string
		maximum       int64
	}{
		{"usage_outcomes", "payload", 24576},
		{"maintenance_jobs", "selector", 2048}, {"maintenance_jobs", "scopes", 2048},
		{"maintenance_jobs", "sources", 4096}, {"maintenance_jobs", "dependency_token", 1024},
		{"maintenance_jobs", "input", 32768}, {"maintenance_jobs", "coalesce(result,'')", 32768},
		{"erasure_usage_outcome_redactions", "marker", 1024}, {"erasure_operational_redactions", "marker", 1024},
	} {
		var size, bad int64
		q := "SELECT coalesce(sum(length(CAST(" + body.column + " AS BLOB))),0),coalesce(sum(CASE WHEN typeof(" + body.column + ")='text' AND length(CAST(" + body.column + " AS BLOB))<=? THEN 0 ELSE 1 END),0) FROM " + body.table
		if err := p.exec.QueryRowContext(p.ctx, q, body.maximum).Scan(&size, &bad); err != nil {
			return err
		}
		if bad != 0 || size < 0 {
			return errErasureBasisSource
		}
		if size > int64(p.observer.maxBytes)-payloadBytes {
			return errErasureBasisMutationBudget
		}
		payloadBytes += size
	}
	n, limit := int64(len(cohort)), int64(p.observer.maxBytes)
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	copies := n + 1
	if copies > limit/65536 {
		return errErasureBasisMutationBudget
	}
	// A dependency or marker captures its complete owner again. Reserve every
	// owner body N+1 times and at most 512 witnesses/32 source slots per capture.
	for _, term := range [][2]int64{{payloadBytes, 16 * copies}, {65536 * copies, copies}} {
		remaining := scope.remaining()
		if term[1] <= 0 || term[0] > remaining/term[1] {
			return errErasureBasisMutationBudget
		}
		if err := charge(term[0] * term[1]); err != nil {
			return err
		}
	}
	for _, id := range cohort {
		var err error
		if id.family == "maintenance_jobs" {
			_, err = captureErasureBasisRemainingUsing(p.ctx, p.exec, id.family, id.key)
		} else {
			_, err = captureErasureBasisUsageSoloUsing(p.ctx, p.exec, id.family, id.key)
		}
		if err != nil {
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
