package store

import (
	"context"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// Completeness describes all consumers of these inputs, not the completeness
// of the external inputs they read. Their own capture still authenticates rows.
var erasureBasisSoloCompleteFamilies = []string{
	"solo_sessions", "solo_session_admissions", "solo_session_consumers",
	"solo_session_admission_seals", "solo_session_consumer_receipts", "solo_session_phases",
	"solo_commands", "solo_command_initial_steps", "solo_session_effects",
	"solo_effect_sources", "solo_effect_seals", "solo_previews", "solo_preview_effects",
	"solo_preview_seals", "solo_command_steps", "solo_compensation_receipts",
	"solo_support_barriers", "solo_integrity_jobs", "solo_integrity_steps",
	"solo_restore_dispositions", "solo_historical_authority", "solo_targets",
	"solo_payloads", "solo_payload_sources", "solo_payload_seals", "solo_payload_redactions",
}

func erasureBasisComposeSoloRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range erasureBasisSoloCompleteFamilies {
		rule, ok := out[family]
		if !ok || rule.complete {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.complete = true
		out[family] = rule
	}
	for family := range erasureBasisSoloCompleteReadGraph() {
		rule, ok := out[family]
		if !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.selectors = append(rule.selectors, erasureBasisSoloCompleteReadDependents)
		out[family] = rule
	}
	return out, nil
}

// The existing owner still enforces retained-cut/registry/admission and final
// publication authority. This call does not substitute for any of those proofs.
func (p *erasureBasisPublication) publishSoloChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeSoloRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

// 061/064 native triggers forbid UPDATE/DELETE of this immutable cohort. Refuse
// such observations explicitly rather than infer old FK values from final SQL.
// The one allowed payload update preserves every inverse-routing tuple; native
// capture validates the receipt-redaction equation and prior catalog traversal
// supplies the previous fact. No changed identity/rekey is accepted here.
func erasureBasisSoloSupportedMutations(rows []erasureBasisMutation) error {
	for _, row := range rows {
		solo := false
		for _, family := range erasureBasisSoloCompleteFamilies {
			if row.Family == family {
				solo = true
				break
			}
		}
		if !solo {
			continue
		}
		switch row.Operation {
		case sqlite3.SQLITE_INSERT:
			if row.OldKey != "" || row.NewKey == "" {
				return errErasureBasisDependencyUncovered
			}
		case sqlite3.SQLITE_UPDATE:
			if row.Family != "solo_payloads" || row.OldKey == "" || row.OldKey != row.NewKey {
				return errErasureBasisDependencyUncovered
			}
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	return nil
}

// One deduplicated bounded frontier joins existing reviewed read graphs. In
// particular the external State compensation reader is not a Solo leaf.
func erasureBasisSoloCompleteReadGraph() map[string][]erasureBasisInverseQuery {
	graph := erasureBasisSoloAuthorityReadGraph()
	origin := erasureBasisSoloOriginReadGraph()
	for _, family := range []string{"intake_events", "erasure_receipts", "erasure_objects"} {
		graph[family] = append(graph[family], origin[family]...)
	}
	graph["solo_compensation_receipts"] = append(graph["solo_compensation_receipts"], erasureBasisInverseQuery{
		output: "state_intake_identities", predicate: "receipt_id=(SELECT event_id FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal=?)", parts: []int{0, 1},
	})
	return graph
}

func erasureBasisSoloCompleteReadDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if err := erasureBasisSoloSupportedMutations(p.observer.rows); err != nil {
		return err
	}
	if err := requireSoloAuthorityObjectProjection(p.ctx, p.exec); err != nil {
		return err
	}
	graph := erasureBasisSoloCompleteReadGraph()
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
		parts, err := decodeErasureBasisNativeKey(p.ctx, current.family, current.key)
		if err != nil {
			return err
		}
		if current.family == "atoms" {
			query := erasureBasisInverseQuery{output: "solo_historical_authority", index: "erasure_basis_solo_authority_object_reverse", predicate: "object_id=?", parts: []int{0}}
			if err := erasureBasisDependencyBudgetRows(p, scope, query, []any{parts[0]}, "erasure_basis_solo_authority_objects", add); err != nil {
				return err
			}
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
	// No identity escapes until every native query and cumulative budget has
	// validated the whole cohort. A late failure cannot expose a prefix.
	if err := p.ctx.Err(); err != nil {
		return err
	}
	for _, current := range queue[1:] {
		if err := emit(current); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
