package store

import "context"

// The two command/participant cohorts and frontier have no native capture
// consumers outside this operational adapter. Their source versions/records
// also feed other adapters and retain their existing completeness status.
func erasureBasisComposeKnowledgeOperationalRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+8)
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"knowledge_invalidation_commands", "knowledge_invalidation_participants", "knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants", "knowledge_lineage_frontier"} {
		if prior := out[family]; prior.complete || len(prior.selectors) != 0 {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisKnowledgeOperationalDependents}}
	}
	for _, family := range []string{"knowledge_versions", "assertion_versions", "knowledge_records"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisKnowledgeOperationalDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishKnowledgeOperationalChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeKnowledgeOperationalRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisKnowledgeOperationalDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || emit == nil {
		return errErasureBasisPublication
	}
	budgetScope := p.dependencyScope()
	defer budgetScope.close()
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	query := func(output, index, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: output, index: index, predicate: predicate}, args, emit)
	}
	cohort := func(command, participants string) error {
		// Do not require the input row to exist. An absent participant at this
		// command address still changes the whole group's count/hash validation.
		for _, family := range []string{command, participants} {
			if err := query(family, "", "principal=? AND command_id=?", parts[0], parts[1]); err != nil {
				return err
			}
		}
		return p.ctx.Err()
	}
	switch id.family {
	case "knowledge_invalidation_commands", "knowledge_invalidation_participants":
		return cohort("knowledge_invalidation_commands", "knowledge_invalidation_participants")
	case "knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants":
		return cohort("knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants")
	case "knowledge_versions":
		for _, q := range []erasureBasisInverseQuery{
			{output: "knowledge_invalidation_participants", index: "knowledge_invalidation_projection_witness", predicate: "knowledge_id=? AND revision=?"},
			{output: "knowledge_lineage_sweep_participants", index: "erasure_basis_knowledge_sweep_version", predicate: "knowledge_id=? AND revision=?"},
			{output: "knowledge_lineage_sweep_commands", index: "erasure_basis_knowledge_sweep_origin", predicate: "origin_id=? AND origin_revision=?"},
			{output: "knowledge_lineage_frontier", predicate: "origin_id=? AND origin_revision=?"},
		} {
			if err := erasureBasisAuthorityBudgetQuery(p, budgetScope, q, []any{parts[0], parts[1]}, emit); err != nil {
				return err
			}
		}
		return p.ctx.Err()
	case "assertion_versions":
		return query("knowledge_invalidation_commands", "knowledge_invalidation_checkpoint", "assertion_id=? AND source_version=?", parts[0], parts[1])
	case "knowledge_records":
		return query("knowledge_lineage_frontier", "erasure_basis_knowledge_frontier_node", "node_id=?", parts[0])
	case "knowledge_lineage_frontier":
		return p.ctx.Err() // No other native capture reads this table.
	default:
		return errErasureBasisDependencyUncovered
	}
}
