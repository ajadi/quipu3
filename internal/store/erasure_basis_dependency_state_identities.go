package store

import (
	"database/sql"
	"errors"
)

// State identity readers share receipt validity, including LEFT JOIN absence.
// The image composer is a required predecessor. Auxiliary input families keep
// their independently supplied completeness; this does not enroll a writer.
func erasureBasisComposeStateIdentityRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	for _, family := range []string{"state_projection", "state_retention_views", "state_retention_checkpoints", "state_checkpoint"} {
		if !base[family].complete {
			return nil, errErasureBasisDependencyUncovered
		}
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"state_authority", "state_intake_identities", "state_effects"} {
		rule := out[family]
		if rule.complete {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.complete = true
		rule.selectors = append(rule.selectors, erasureBasisStateIdentityDependents)
		out[family] = rule
	}
	for _, family := range []string{"intake_events", "intake_outbox", "solo_session_effects", "solo_preview_effects", "solo_compensation_receipts", "working_context_dependencies"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisStateIdentityDependents)
		out[family] = rule
	}
	return out, nil
}

// Only directed native readers appear here. Compensation follows the original
// identity through the session/preview selectors; it never inventories sessions.
func erasureBasisStateIdentityReadGraph() map[string][]erasureBasisInverseQuery {
	q := func(output, index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: output, index: index, predicate: predicate, parts: parts}
	}
	graph := map[string][]erasureBasisInverseQuery{
		"state_intake_identities": {
			q("solo_session_effects", "", "origin_kind='intake' AND origin_id=?", 0),
			q("working_context_dependencies", "working_context_dependency_identity", "dependency_kind='state_effect' AND dependency_id=?", 0),
		},
		"intake_events": {
			// The singleton reads intake_events.rowid == sequence. Final presence
			// supplies the new edge; its retained source relation supplies deletion.
			q("state_checkpoint", "", "singleton=1 AND sequence=(SELECT rowid FROM intake_events WHERE receipt_id=?)", 0),
		},
		"solo_session_effects": {q("solo_preview_effects", "erasure_basis_preview_effect", "session_id=? AND session_effect_ordinal=?", 0, 1)},
		"solo_preview_effects": {q("solo_compensation_receipts", "erasure_basis_compensation_preview", "preview_id=? AND effect_ordinal=?", 0, 1)},
		"solo_compensation_receipts": {
			q("state_intake_identities", "", "receipt_id=(SELECT event_id FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal=?)", 0, 1),
		},
		"working_context_dependencies": {
			q("working_context_versions", "", "context_id=? AND revision=?", 0, 1),
			q("working_context_records", "", "context_id=?", 0),
			q("working_context_commands", "", "context_id=? AND revision=?", 0, 1),
		},
	}
	// These keys are stable receipt identities even if the final row is absent.
	for _, family := range []string{"state_authority", "state_intake_identities", "intake_events", "intake_outbox"} {
		for _, output := range []string{"state_authority", "state_intake_identities", "state_effects"} {
			graph[family] = append(graph[family], q(output, "", "receipt_id=?", 0))
		}
	}
	for _, family := range []string{"state_authority", "state_intake_identities"} {
		graph[family] = append(graph[family], q("intake_events", "", "receipt_id=?", 0))
	}
	// This is the exact historical payload lookup, not the rest of Solo's graph.
	graph["state_effects"] = append(graph["state_effects"], erasureBasisSoloHistoricalReadGraph()["state_effects"]...)
	return graph
}

func erasureBasisStateIdentityDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.sequence < 2 || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	graph := erasureBasisStateIdentityReadGraph()
	if _, ok := graph[id.family]; !ok {
		return errErasureBasisDependencyUncovered
	}
	queue := []erasureBasisPublicationIdentity{}
	seen := map[string]bool{}
	remaining, usedRows := p.observer.maxBytes, 0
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
		if usedRows >= p.observer.maxRows || cost > remaining {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		remaining -= cost
		usedRows++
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
		if current.family == "intake_outbox" && parts[1] != "state" {
			continue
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
		if current.family != "state_effects" {
			continue
		}
		// Final receipt and latest prior outgoing source are independent routes:
		// identity/authority facts do not carry a reverse relation to the effect
		// whose LEFT JOIN they validate. Deleting both final rows must still reach
		// the retained receipt's other readers.
		if err := erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: "intake_events", predicate: "receipt_id=(SELECT receipt_id FROM state_effects WHERE sequence=?)"}, parts, add); err != nil {
			return err
		}
		if err := p.stateEffectPriorSource(current, &remaining, &usedRows, add); err != nil {
			return err
		}
		if err := erasureBasisStateEffectImageDependents(p, current, add); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}

// This is a predecessor catalog seek, not a native authority shortcut. No
// metadata/chunks are hydrated. Every live canonical effect has exactly one
// source relation; ambiguity or a malformed typed address refuses publication.
func (p *erasureBasisPublication) stateEffectPriorSource(id erasureBasisPublicationIdentity, remaining, rows *int, emit func(erasureBasisPublicationIdentity) error) error {
	const descriptorBytes = 256
	scope := p.dependencyScope()
	defer scope.close()
	if *rows >= p.observer.maxRows || *remaining < descriptorBytes {
		return errErasureBasisMutationBudget
	}
	if err := scope.charge(descriptorBytes); err != nil {
		return err
	}
	*rows += 1
	*remaining -= descriptorBytes
	var sequence, ordinal int64
	var disposition string
	err := p.exec.QueryRowContext(p.ctx, `SELECT sequence,ordinal,disposition FROM erasure_basis_facts INDEXED BY erasure_basis_asof WHERE family=? AND native_key=? AND sequence<? ORDER BY sequence DESC LIMIT 1`, id.family, id.key, p.sequence).Scan(&sequence, &ordinal, &disposition)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // actual INSERT provenance is checked by the publication closure
	}
	if err != nil || disposition == "tombstone" {
		return err
	}
	if disposition != "live" {
		return errErasureBasisDependencyUncovered
	}
	// Bound the entire ordinal cohort before a predicate can scan it. This uses
	// the relation primary-key prefix and shares the traversal's cumulative budget.
	available := min(p.observer.maxRows-*rows, *remaining/descriptorBytes, int(scope.remaining()/descriptorBytes))
	var cohort int
	if err := p.exec.QueryRowContext(p.ctx, `SELECT count(*) FROM (SELECT 1 FROM erasure_basis_relations WHERE sequence=? AND ordinal=? LIMIT ?)`, sequence, ordinal, available+1).Scan(&cohort); err != nil {
		return err
	}
	if cohort > available {
		return errErasureBasisMutationBudget
	}
	if err := scope.charge(int64(cohort) * descriptorBytes); err != nil {
		return err
	}
	*rows += cohort
	*remaining -= cohort * descriptorBytes
	// CASE checks key bytes before hydration; the scalar count detects duplicate
	// sources inside the already admitted ordinal cohort. Metadata is never read.
	limit := min(2048, *remaining, int(scope.remaining()))
	if limit < 1 {
		return errErasureBasisMutationBudget
	}
	// Reserve the CASE-bounded source key before SQL hydration. Keep it live
	// through emit, whose parent may retain another copy of this identity.
	if err := scope.charge(int64(limit)); err != nil {
		return err
	}
	var key sql.NullString
	var revision, count int64
	err = p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN length(CAST(target_native_key AS BLOB))<=? THEN target_native_key END,target_revision,(SELECT count(*) FROM (SELECT 1 FROM erasure_basis_relations WHERE sequence=? AND ordinal=? AND predicate='source' AND target_family='intake_events' LIMIT 2)) FROM erasure_basis_relations WHERE sequence=? AND ordinal=? AND predicate='source' AND target_family='intake_events' ORDER BY relation LIMIT 1`, limit, sequence, ordinal, sequence, ordinal).Scan(&key, &revision, &count)
	if err != nil {
		return err
	}
	if !key.Valid || revision != 1 || count != 1 {
		return errErasureBasisDependencyUncovered
	}
	*remaining -= len(key.String)
	if _, err := decodeErasureBasisNativeKey(p.ctx, "intake_events", key.String); err != nil {
		return err
	}
	return emit(erasureBasisPublicationIdentity{family: "intake_events", key: key.String})
}
