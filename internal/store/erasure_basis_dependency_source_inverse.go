package store

// Whole native PK cohorts deliberately retain negative and old-address reads.
// This adapter closes incoming reads of Source6 and the four small Source
// owners. Other consumers of these inputs still govern global completeness.
var erasureBasisSourceInverseFamilies = []string{
	"intake_events", "evidence_records", "assertions", "assertion_versions", "evidence_assessments", "evidence_assessment_basis",
	"client_attribution", "intake_outbox", "source_lifecycle_receipts", "source_retention_receipts",
}

func erasureBasisSourceInverseInput(family string) bool {
	for _, own := range erasureBasisSourceInverseFamilies {
		if own == family {
			return true
		}
	}
	switch family {
	case "state_authority", "state_effects", "client_grants", "client_grant_events",
		"erasure_payload_redactions", "erasure_receipts", "erasure_objects":
		return true
	}
	return false
}

func erasureBasisProductionSourceInverseRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionUsageMaintenanceInverseRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisSourceInverseInput(family) {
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
				return erasureBasisSourceInverseCollect(p, id, inherited, emit)
			}}
		}
		// Other incoming consumers still control every completeness declaration.
		out[family] = rule
	}
	return out, guards.ctx.Err()
}

func erasureBasisSourceInverseDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisSourceInverseCollect(p, id, nil, emit)
}

func erasureBasisSourceInverseCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisSourceInverseInput(root.family) {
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
	for _, family := range erasureBasisSourceInverseFamilies {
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
	// Aggregate only scalar lengths before hydration, including repeated reads
	// through assertion heads, founding Evidence and complete assessment witnesses.
	// Native readers retain authority over JSON, projections and first GC seals.
	var payloadBytes int64
	for _, body := range []struct {
		table, column string
		maximum       int64
	}{
		{"intake_events", "source_namespace", 16384}, {"intake_events", "event_id", 16384}, {"intake_events", "event_type", 16384},
		{"intake_events", "fingerprint", 16384}, {"intake_events", "scopes", 16384}, {"intake_events", "coalesce(correlation_id,'')", 16384}, {"intake_events", "coalesce(causation_id,'')", 16384}, {"intake_events", "payload_state", 16384},
		{"evidence_records", "trusted_source", 16384}, {"evidence_records", "claimed_actor", 2048}, {"evidence_records", "statement_kind", 16384}, {"evidence_records", "memberships", 16384}, {"evidence_records", "privacy_class", 16384}, {"evidence_records", "retention_class", 16384},
		{"assertions", "source_namespace", 128},
		{"assertion_versions", "evidence_id", 2048}, {"assertion_versions", "supporting_roots", 2048}, {"assertion_versions", "opposing_roots", 2048}, {"assertion_versions", "status", 2048}, {"assertion_versions", "coalesce(accepted_by,'')", 2048},
		{"evidence_assessments", "actor", 24576}, {"evidence_assessments", "command_id", 24576}, {"evidence_assessments", "fingerprint", 24576}, {"evidence_assessments", "kind", 24576}, {"evidence_assessments", "evidence_metadata", 24576}, {"evidence_assessments", "metadata_hash", 24576}, {"evidence_assessments", "independent_of", 24576}, {"evidence_assessments", "refs_hash", 24576}, {"evidence_assessments", "binding_hash", 24576},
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
	// Each assertion head walks its versions; each assessment/basis walks at
	// most 16 witnesses. All such versions/basis rows are already in N. Reserve
	// 64 copies of every native field per cohort row, plus remaining projections
	// (each <=8192), IDs, relation structs, decoder and marshaler scratch.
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
		var err error
		switch id.family {
		case "client_attribution", "intake_outbox", "source_lifecycle_receipts", "source_retention_receipts":
			_, err = captureErasureBasisRemainingUsing(p.ctx, p.exec, id.family, id.key)
		default:
			_, err = captureErasureBasisSourceUsing(p.ctx, p.exec, id.family, id.key)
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
