package store

import "context"

// Only parent edges/bindings have all their native capture readers covered
// here. Knowledge sources/identities/records/versions/commands also feed other
// adapters; adding their structural routes does not certify those families.
func erasureBasisComposeKnowledgeStructureRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+7)
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"knowledge_parent_edges", "knowledge_parent_bindings"} {
		if prior := out[family]; prior.complete || len(prior.selectors) != 0 {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisKnowledgeStructureDependents}}
	}
	for _, family := range []string{"knowledge_records", "knowledge_versions", "knowledge_sources", "knowledge_source_identities", "knowledge_commands"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisKnowledgeStructureDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishKnowledgeStructureChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeKnowledgeStructureRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisKnowledgeStructureDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || emit == nil {
		return errErasureBasisPublication
	}
	budgetScope := p.dependencyScope()
	defer budgetScope.close()
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	query := func(output, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: output, predicate: predicate}, args, emit)
	}
	// These five adapters all call erasureBasisStructuredKnowledge, validating
	// complete sources, source identities, parent bindings and parent-source
	// subsets. Select by cohort address, even when the input row is absent.
	cohort := func(knowledge any, revision any) error {
		for _, family := range []string{"knowledge_versions", "knowledge_sources", "knowledge_parent_edges", "knowledge_parent_bindings", "knowledge_commands"} {
			if err := query(family, "knowledge_id=? AND revision=?", knowledge, revision); err != nil {
				return err
			}
		}
		return p.ctx.Err()
	}
	children := func(knowledge any, revision any) error {
		// Existing parent edge identity carries the child's cohort address. The
		// fixed point then expands it through the same cohort rule above. A new
		// source need not have appeared in ANY old catalog relation to be found.
		return erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: "knowledge_parent_edges", index: "knowledge_children_by_parent", predicate: "parent_id=? AND parent_revision=?"}, []any{knowledge, revision}, emit)
	}
	switch id.family {
	case "knowledge_sources", "knowledge_parent_edges", "knowledge_parent_bindings":
		if err := cohort(parts[0], parts[1]); err != nil {
			return err
		}
		if id.family == "knowledge_sources" {
			return children(parts[0], parts[1])
		}
		return p.ctx.Err()
	case "knowledge_versions":
		if err := cohort(parts[0], parts[1]); err != nil {
			return err
		}
		if err := query("knowledge_versions", "knowledge_id=? AND revision=?", parts[0], parts[1].(int64)+1); err != nil {
			return err
		}
		if err := query("knowledge_records", "knowledge_id=?", parts[0]); err != nil {
			return err
		}
		if err := query("knowledge_heads", "knowledge_id=?", parts[0]); err != nil {
			return err
		}
		return children(parts[0], parts[1])
	case "knowledge_records", "knowledge_source_identities":
		// The identity COUNT belongs to every revision, not just to the input
		// assertion's source. Emitted versions expand their full cohorts.
		if err := query("knowledge_versions", "knowledge_id=?", parts[0]); err != nil {
			return err
		}
		if id.family == "knowledge_source_identities" {
			return query("knowledge_records", "knowledge_id=?", parts[0])
		}
		return query("knowledge_source_identities", "knowledge_id=?", parts[0])
	case "knowledge_commands":
		// A missing final command uses the retained old reverse relation; final
		// INSERT discovers the bound version via its UNIQUE command identity.
		return query("knowledge_versions", "principal=? AND command_id=?", parts[0], parts[1])
	default:
		return errErasureBasisDependencyUncovered
	}
}
