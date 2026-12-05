package store

// Every direct native Knowledge5 consumer is covered by the predecessor
// incoming equations. This layer adds no query, capture, buffer or authority.
func erasureBasisProductionKnowledgeCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionCutoverCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		switch family {
		case "knowledge_commands", "knowledge_records", "knowledge_source_identities", "knowledge_sources", "knowledge_versions":
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}
