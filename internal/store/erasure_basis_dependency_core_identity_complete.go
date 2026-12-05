package store

// This closed composition certifies only the immutable singleton input. Its
// consumers are global: their negative core EXISTS probes still change when
// singleton 1 is absent. Filtering by the current core_id would lose them.
func erasureBasisProductionCoreIdentityRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionKnowledgeRebuildRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	rule, ok := out["core_metadata"]
	if !ok || rule.complete {
		return nil, errErasureBasisDependencyUncovered
	}
	selectors := append([]erasureBasisDependencySelector(nil), rule.selectors...)
	selectors = append(selectors, erasureBasisCoreIdentityReaders)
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
		if err := erasureBasisCoreIdentityInput(p, id); err != nil {
			return err
		}
		return erasureBasisAtomAuthorityBuffer(p, id, selectors, emit)
	}}
	rule.complete = true
	out["core_metadata"] = rule
	if _, err = erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

var erasureBasisCoreIdentityQueries = []erasureBasisInverseQuery{
	{output: "solo_commands", index: "erasure_basis_solo_commands_core", predicate: "1"},
	{output: "solo_sessions", index: "erasure_basis_solo_sessions_core", predicate: "1"},
	{output: "erasure_receipts", index: "erasure_basis_receipts_core", predicate: "1"},
	{output: "solo_historical_authority", index: "erasure_basis_solo_authority_core", predicate: "1"},
	{output: "erasure_restore_audits", index: "erasure_basis_restore_audit_core", predicate: "1"},
	{output: "erasure_restore_history", index: "erasure_basis_restore_history_core", predicate: "1"},
}

func erasureBasisCoreIdentityInput(p *erasureBasisPublication, id erasureBasisPublicationIdentity) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil {
		return errErasureBasisPublication
	}
	if id.family != "core_metadata" {
		return errErasureBasisDependencyUncovered
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	if parts[0].(int64) != 1 {
		return errErasureBasisIdentity
	}
	// 006 forbids UPDATE/DELETE. A disabled trigger must not silently turn a
	// current-state inverse into an old-image proof.
	for _, mutation := range p.observer.rows {
		if mutation.Family == id.family && mutation.OldKey != "" {
			return errErasureBasisDependencyUncovered
		}
	}
	return p.ctx.Err()
}

func erasureBasisCoreIdentityDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if err := erasureBasisCoreIdentityInput(p, id); err != nil {
		return err
	}
	return erasureBasisAtomAuthorityBuffer(p, id, []erasureBasisDependencySelector{erasureBasisCoreIdentityReaders}, emit)
}

func erasureBasisCoreIdentityReaders(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if err := erasureBasisCoreIdentityInput(p, id); err != nil {
		return err
	}
	for _, query := range erasureBasisCoreIdentityQueries {
		// No residual predicate: every visited covering-index entry is a result.
		// Existing scalar cursor LIMIT + exhaustion probe bounds the entire scan;
		// the enclosing buffer bounds the deduplicated union before any emission.
		if err := p.dependencyNativeInverseQuery(query, nil, emit); err != nil {
			return err
		}
	}
	return p.ctx.Err()
}
