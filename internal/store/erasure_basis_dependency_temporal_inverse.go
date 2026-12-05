package store

// Closed incoming Temporal cohort. Final membership cannot narrow this route:
// source replacement, missing review/job slots and uniqueness probes are reads.
var erasureBasisTemporalInverseFamilies = []string{
	"temporal_assertions", "temporal_frames", "temporal_segments", "temporal_reviews",
	"supersession_temporal_compositions", "supersession_temporal_roles", "supersession_temporal_notifications",
}

func erasureBasisTemporalInverseInput(family string) bool {
	for _, temporal := range erasureBasisTemporalInverseFamilies {
		if temporal == family {
			return true
		}
	}
	switch family {
	case "assertion_versions", "assertions", "evidence_records", "maintenance_jobs",
		"atoms", "events", "supersession_commands", "supersession_history_captures", "supersession_participant_events",
		"erasure_history_redactions", "erasure_receipts", "erasure_objects", "erasure_history_copies", "erasure_gc":
		return true
	}
	return false
}

func erasureBasisProductionTemporalInverseRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionHistoryInverseRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisTemporalInverseInput(family) {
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
				return erasureBasisTemporalInverseCollect(p, id, inherited, emit)
			}}
		}
		// Other direct consumers still govern completeness. Preserve every bit.
		out[family] = rule
	}
	return out, guards.ctx.Err()
}

func erasureBasisTemporalInverseDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisTemporalInverseCollect(p, id, nil, emit)
}

func erasureBasisTemporalInverseCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisTemporalInverseInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	scope := p.dependencyScope()
	defer scope.close()
	charge := scope.charge
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	var frontier, temporal []erasureBasisPublicationIdentity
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
		nestedErr := scope.inherit(selector, root, add)
		if nestedErr != nil {
			return nestedErr
		}
	}
	for _, family := range erasureBasisTemporalInverseFamilies {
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
			if len(temporal) >= p.observer.maxRows {
				return errErasureBasisMutationBudget
			}
			if err := charge(int64(128 + len(id.family) + len(id.key))); err != nil {
				return err
			}
			temporal = append(temporal, id)
			return add(id)
		})
		scope.release(scratch)
		if cursorErr != nil {
			return cursorErr
		}
	}
	// Native PK cursors are exhausted/closed. Before decoding payloads prove the
	// head loops are bounded by the retained frame cohort, not a forged head.
	var invalid bool
	if err := p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM temporal_assertions a WHERE typeof(current_revision)<>'integer' OR current_revision NOT BETWEEN 1 AND 1024 OR current_revision<>(SELECT count(*) FROM temporal_frames f WHERE f.timeline_id=a.timeline_id) OR 1<>(SELECT min(revision) FROM temporal_frames f WHERE f.timeline_id=a.timeline_id) OR current_revision<>(SELECT max(revision) FROM temporal_frames f WHERE f.timeline_id=a.timeline_id))`).Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return errErasureBasisTemporal
	}
	// Count source bytes per actual founding/segment read, retaining duplicate
	// uses. These are scalar native joins, never global JSON membership filters.
	sources := `(SELECT timeline_id,revision,assertion_id,assertion_version FROM temporal_segments UNION ALL SELECT timeline_id,revision,timeline_id,1 FROM temporal_frames) s JOIN assertion_versions v ON v.assertion_id=s.assertion_id AND v.version=s.assertion_version JOIN evidence_records e ON e.evidence_id=v.evidence_id`
	var payloadBytes int64
	for _, payload := range []struct {
		from, column string
		maximum      int64
	}{
		{sources, "v.supporting_roots", 65536}, {sources, "v.opposing_roots", 65536}, {sources, "e.memberships", 65536},
		{"temporal_reviews r JOIN maintenance_jobs j ON j.job_id=r.job_id", "j.sources", 4096},
		{"supersession_temporal_compositions", "request", 65536}, {"supersession_temporal_compositions", "selector", 65536}, {"supersession_temporal_compositions", "receipt", 65536},
		{"supersession_temporal_notifications", "notification", 65536},
	} {
		var size, bad int64
		q := "SELECT coalesce(sum(length(CAST(" + payload.column + " AS BLOB))),0),coalesce(sum(CASE WHEN typeof(" + payload.column + ")='text' AND length(CAST(" + payload.column + " AS BLOB))<=? THEN 0 ELSE 1 END),0) FROM " + payload.from
		if err := p.exec.QueryRowContext(p.ctx, q, payload.maximum).Scan(&size, &bad); err != nil {
			return err
		}
		if bad != 0 || size < 0 {
			return errErasureBasisTemporal
		}
		if size > int64(p.observer.maxBytes)-payloadBytes {
			return errErasureBasisMutationBudget
		}
		payloadBytes += size
	}
	n, limit := int64(len(temporal)), int64(p.observer.maxBytes)
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	copies := n + 1
	if copies > limit/65536 {
		return errErasureBasisMutationBudget
	}
	// Each frame is loaded once by its assertion head, at most N times by
	// frame/segment/review captures and at most 2N times by compositions.
	// 64*(N+1) reserves 16x decoding for these <=4N native reads; weighted
	// source aggregates above already include each frame's 65 source slots.
	// Scalar/metadata scratch is charged separately for the repeated cohort.
	for _, term := range [][2]int64{{payloadBytes, 64 * copies}, {65536 * copies, copies}} {
		remaining := scope.remaining()
		if term[1] <= 0 || term[0] > remaining/term[1] {
			return errErasureBasisMutationBudget
		}
		if err := charge(term[0] * term[1]); err != nil {
			return err
		}
	}
	for _, id := range temporal {
		if _, err := captureErasureBasisTemporalUsing(p.ctx, p.exec, id.family, id.key); err != nil {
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
