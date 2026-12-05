package store

// Solo payload/session/target native readers. Compose the already-reviewed
// command/preview control closure so payload changes reach its negative reads.
// This is reader discovery, not an enrollment/completeness declaration. External
// historical authorities, core/grant heads and old DELETE images are supplied by
// their native selectors and retained reverse catalog, respectively.
func erasureBasisSoloRemainingReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisSoloControlReadGraph()
	q := func(output, index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: output, index: index, predicate: predicate, parts: parts}
	}
	add := func(input string, queries ...erasureBasisInverseQuery) {
		graph[input] = append(graph[input], queries...)
	}
	// Separate equality seeks avoid an OR/IN table scan across unrelated payload
	// columns. Each prefix is backed by the explicit migration below.
	for _, owner := range []struct{ family, column, index string }{
		{"solo_sessions", "label_payload_id", "erasure_basis_session_label"},
		{"solo_session_admissions", "origin_payload_id", "erasure_basis_admission_payload"},
		{"solo_session_consumer_receipts", "result_payload_id", "erasure_basis_consumer_result"},
		{"solo_commands", "request_payload_id", "erasure_basis_command_request"},
		{"solo_session_effects", "exact_fields_payload_id", "erasure_basis_effect_fields"},
		{"solo_session_effects", "before_payload_id", "erasure_basis_effect_before"},
		{"solo_session_effects", "after_payload_id", "erasure_basis_effect_after"},
		{"solo_previews", "selector_payload_id", "erasure_basis_preview_selector"},
		{"solo_previews", "witness_payload_id", "erasure_basis_preview_witness"},
		{"solo_preview_effects", "payload_id", "erasure_basis_preview_payload"},
		{"solo_preview_seals", "coverage_payload_id", "erasure_basis_preview_coverage"},
		{"solo_command_steps", "postcondition_payload_id", "erasure_basis_step_postcondition"},
		{"solo_command_steps", "result_payload_id", "erasure_basis_step_result"},
		{"solo_compensation_receipts", "result_payload_id", "erasure_basis_compensation_result"},
		{"solo_support_barriers", "reason_payload_id", "erasure_basis_barrier_reason"},
		{"solo_integrity_jobs", "witness_payload_id", "erasure_basis_integrity_witness"},
		{"solo_integrity_steps", "range_payload_id", "erasure_basis_integrity_range"},
		{"solo_integrity_steps", "findings_payload_id", "erasure_basis_integrity_findings"},
		{"solo_restore_dispositions", "reason_payload_id", "erasure_basis_restore_reason"},
		{"solo_restore_dispositions", "uncertainty_payload_id", "erasure_basis_restore_uncertainty"},
	} {
		add("solo_payloads", q(owner.family, owner.index, owner.column+"=?", 0))
	}
	add("solo_payloads", q("solo_payload_sources", "", "payload_id=?", 0), q("solo_payload_seals", "", "payload_id=?", 0), q("solo_payload_redactions", "", "payload_id=?", 0))
	// Direct PK routes preserve absent seal/source/redaction dependencies. Never
	// JOIN the changed row away before deriving its payload owner.
	for _, family := range []string{"solo_payload_sources", "solo_payload_seals", "solo_payload_redactions"} {
		add(family, q("solo_payloads", "", "payload_id=?", 0))
	}
	add("solo_sessions",
		q("solo_session_admissions", "", "session_id=?", 0),
		q("solo_session_phases", "", "session_id=?", 0),
		q("solo_session_effects", "", "session_id=?", 0))
	add("solo_session_admissions",
		q("solo_sessions", "", "session_id=(SELECT session_id FROM solo_session_admissions WHERE admission_id=?)", 0),
		q("solo_payloads", "", "payload_id=(SELECT origin_payload_id FROM solo_session_admissions WHERE admission_id=?)", 0),
		q("solo_session_consumers", "", "admission_id=?", 0),
		q("solo_session_admission_seals", "", "admission_id=?", 0),
		q("solo_session_consumer_receipts", "", "admission_id=?", 0),
		q("solo_session_effects", "erasure_basis_effects_admission", "admission_id=?", 0))
	for _, family := range []string{"solo_session_consumers", "solo_session_admission_seals", "solo_session_consumer_receipts"} {
		// A missing consumer receipt still invalidates phase 3's NOT EXISTS
		// predicate. Key part 0 reaches the existing admission without a receipt.
		add(family, q("solo_session_admissions", "", "admission_id=?", 0))
	}
	add("solo_session_phases", q("solo_sessions", "", "session_id=?", 0))
	add("solo_commands", q("solo_session_phases", "erasure_basis_phase_command", "command_id=?", 0),
		q("solo_integrity_jobs", "", "command_id=?", 0), q("solo_integrity_steps", "", "command_id=?", 0),
		q("solo_restore_dispositions", "", "disposition_command_id=?", 0),
		q("solo_restore_dispositions", "erasure_basis_restore_command", "restore_command_id=?", 0))
	add("solo_targets",
		q("solo_payload_sources", "solo_payload_source_lookup", "target_ref_id=?", 0),
		q("solo_session_effects", "solo_session_effect_target", "target_ref_id=?", 0),
		q("solo_effect_sources", "solo_effect_source_lookup", "target_ref_id=?", 0),
		q("solo_preview_effects", "erasure_basis_preview_target", "target_ref_id=?", 0),
		q("solo_compensation_receipts", "erasure_basis_compensation_target", "target_ref_id=?", 0),
		q("solo_support_barriers", "solo_support_barrier_lookup", "target_ref_id=?", 0))
	add("solo_session_effects",
		// Whole bounded session cohort covers predecessor and phase effect_count;
		// it is an indexed owner-prefix query, never a global inventory sweep.
		q("solo_sessions", "", "session_id=?", 0),
		q("solo_effect_sources", "", "session_id=? AND ordinal=?", 0, 1),
		q("solo_effect_seals", "", "session_id=? AND ordinal=?", 0, 1),
		q("solo_preview_effects", "erasure_basis_preview_effect", "session_id=? AND session_effect_ordinal=?", 0, 1))
	for _, family := range []string{"solo_effect_sources", "solo_effect_seals"} {
		add(family, q("solo_session_effects", "", "session_id=? AND ordinal=?", 0, 1))
	}
	add("solo_integrity_jobs", q("solo_integrity_steps", "", "job_id=?", 0))
	// Every later integrity step authenticates its predecessor's digest. Route
	// through the indexed job owner even when the changed step is absent.
	add("solo_integrity_steps", q("solo_integrity_jobs", "", "job_id=?", 0))
	// Leaf identities are explicit graph members; their metadata has no further
	// in-scope readers. This does not mark the family globally complete.
	for _, family := range []string{"solo_restore_dispositions"} {
		if _, exists := graph[family]; !exists {
			graph[family] = nil
		}
	}
	return graph
}

// Same budgeted frontier protocol as command/preview control. Native cursor
// callbacks enqueue typed identities; actual capture runs only after it closes.
func erasureBasisSoloRemainingReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisSoloRemainingReadGraph()
	if _, ok := graph[id.family]; !ok {
		return errErasureBasisDependencyUncovered
	}
	queue := make([]erasureBasisPublicationIdentity, 0)
	seen := make(map[string]bool)
	scope := p.dependencyScope()
	defer scope.close()
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, next.family, next.key); err != nil {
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
	if err := add(id); err != nil {
		return err
	}
	for n := 0; n < len(queue); n++ {
		current := queue[n]
		if n != 0 {
			if err := emit(current); err != nil {
				return err
			}
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, current.family, current.key)
		if err != nil {
			return err
		}
		for _, query := range graph[current.family] {
			args := make([]any, len(query.parts))
			for i, part := range query.parts {
				if part < 0 || part >= len(parts) {
					return errErasureBasisDependencyUncovered
				}
				args[i] = parts[part]
			}
			if err := erasureBasisAuthorityBudgetQuery(p, scope, query, args, add); err != nil {
				return err
			}
		}
	}
	return p.ctx.Err()
}
