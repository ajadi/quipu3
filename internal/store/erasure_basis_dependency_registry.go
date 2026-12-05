package store

import "sort"

// This is the compiled read-rule composition, not an enrollment certificate.
// Its sessions belong to the real publication transaction. Constructing it
// neither bootstraps a projection nor admits a mutation or seals a cut.
func erasureBasisProductionDependencyRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	if guards == nil || policy == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	if err := guards.live(); err != nil {
		return nil, err
	}
	if policy.ctx != guards.ctx || policy.exec != guards.exec || policy.maxRows < 1 || policy.maxBytes < 1 {
		return nil, errErasureBasisDependencyUncovered
	}
	if err := policy.charge(0, 0); err != nil {
		return nil, err
	}
	registry, err := erasureBasisComposeAtomRegistry(erasureBasisHeadDependencyRegistry(), guards)
	if err != nil {
		return nil, err
	}
	// Order preserves the prerequisites and conditional conflicts of the native
	// composers. CPScope already includes CPInput; AuthorityLedger includes its
	// authority traversal, while standalone Grant inputs still need attachment.
	for _, compose := range []func(erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error){
		erasureBasisComposeStateImageRegistry,
		erasureBasisComposeStateIdentityRegistry,
		erasureBasisComposeKnowledgeStructureRegistry,
		erasureBasisComposeKnowledgeOperationalRegistry,
		erasureBasisComposeEpisodeRegistry,
		erasureBasisComposeEpisodeExternalRegistry,
		composeCPScopeRegistry,
		erasureBasisComposeCPSealRegistry,
		erasureBasisComposeAuthorityRegistry,
		policy.compose,
		erasureBasisComposeAuthorityLedgerRegistry,
		erasureBasisComposeLedgerCoreReceiptRegistry,
	} {
		registry, err = compose(registry)
		if err != nil {
			return nil, err
		}
	}
	// Origin includes Remaining; Authority includes Historical and Remaining.
	// Attach each maximal graph once, retaining distinct Origin and Control
	// readers. These attachments never promote a partial family to complete.
	for _, group := range []struct {
		graph            map[string][]erasureBasisInverseQuery
		selectDependents erasureBasisDependencySelector
	}{
		{erasureBasisGrantReadGraph(), erasureBasisGrantReadDependents},
		{erasureBasisSoloControlReadGraph(), erasureBasisSoloControlReadDependents},
		{erasureBasisSoloOriginReadGraph(), erasureBasisSoloOriginReadDependents},
		{erasureBasisSoloAuthorityReadGraph(), erasureBasisSoloAuthorityReadDependents},
	} {
		registry, err = erasureBasisAppendDependencyGraph(registry, group.graph, group.selectDependents)
		if err != nil {
			return nil, err
		}
	}
	// Only this closed constructor can certify the three Episode inputs: the
	// internal whole-cohort equations and external Procedure/marker reads above
	// are both installed. Native 018/047 preserve every inverse routing key on
	// allowed payload redactions and forbid deletion/replacement; command rows
	// are immutable. Standalone Episode composers intentionally stay partial.
	for _, family := range []string{"episodes", "episode_entries", "episode_commands"} {
		rule := registry[family]
		if rule.complete || len(rule.selectors) < 2 {
			return nil, errErasureBasisDependencyUncovered
		}
		rule.complete = true
		registry[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(registry); err != nil {
		return nil, err
	}
	return registry, guards.ctx.Err()
}

// Appending is deliberately unable to mint completeness. Validate the whole
// closed graph before returning a detached registry, including native leaves.
func erasureBasisAppendDependencyGraph(base erasureBasisDependencyRegistry, graph map[string][]erasureBasisInverseQuery, selector erasureBasisDependencySelector) (erasureBasisDependencyRegistry, error) {
	if base == nil || graph == nil || selector == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	for family, queries := range graph {
		if _, ok := base[family]; !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		for _, query := range queries {
			if _, ok := base[query.output]; !ok {
				return nil, errErasureBasisDependencyUncovered
			}
		}
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if _, reached := graph[family]; reached {
			rule.selectors = append(rule.selectors, selector)
		}
		out[family] = rule
	}
	return out, nil
}

// The residual is derived from the executable result, never a separate list of
// asserted completion. Missing or unknown families are structural errors.
func erasureBasisDependencyResidual(registry erasureBasisDependencyRegistry) ([]string, error) {
	families := erasureBasisCaptureFamilies()
	if len(registry) != len(families) {
		return nil, errErasureBasisDependencyUncovered
	}
	residual := make([]string, 0)
	for _, family := range families {
		rule, ok := registry[family]
		if !ok {
			return nil, errErasureBasisDependencyUncovered
		}
		for _, selector := range rule.selectors {
			if selector == nil {
				return nil, errErasureBasisDependencyUncovered
			}
		}
		if !rule.complete {
			residual = append(residual, family)
		}
	}
	sort.Strings(residual)
	return residual, nil
}
