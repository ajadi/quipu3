package store

import "context"

// This composes only image/retention readers. In particular, adding the State
// effect selector does NOT certify effect completeness: identity, compensation,
// CP and Solo readers still require the independently supplied base routes.
func erasureBasisComposeStateImageRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+4)
	for family, rule := range base {
		out[family] = rule
	}
	for _, family := range []string{"state_projection", "state_retention_views", "state_retention_checkpoints", "state_checkpoint"} {
		if prior := out[family]; prior.complete || len(prior.selectors) != 0 {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisStateImageDependents}}
	}
	effect := out["state_effects"]
	// Allocate a new slice; composing must not mutate the base registry's backing
	// array, including when the base reserved spare selector capacity.
	effect.selectors = append(append([]erasureBasisDependencySelector(nil), effect.selectors...), erasureBasisStateEffectImageDependents)
	out["state_effects"] = effect
	return out, nil
}

func (p *erasureBasisPublication) publishStateImageChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeStateImageRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisStateImageDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	budgetScope := p.dependencyScope()
	defer budgetScope.close()
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	query := func(output, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: output, predicate: predicate}, args, emit)
	}
	switch id.family {
	case "state_projection":
		// Marker capture reads the native image even when no final image exists.
		// All revisions are selected: a changed/deleted image can invalidate a
		// marker whose address no longer equals the final image revision.
		copyID := erasureStateID(parts[0].(string), parts[1].(string), parts[2].(string))
		return query("erasure_operational_redactions", "copy_kind='state_projection' AND copy_id=?", copyID)
	case "state_retention_views":
		if err := query("state_retention_checkpoints", "horizon_sequence=?", parts[0]); err != nil {
			return err
		}
		copyID := erasureStateID(parts[1].(string), parts[2].(string), parts[3].(string))
		return query("erasure_operational_redactions", "copy_kind='state_view' AND copy_id=? AND copy_revision=?", copyID, parts[0])
	case "state_retention_checkpoints":
		// Every view checks header validity, including checkpoint absence.
		if err := query("state_retention_views", "horizon_sequence=?", parts[0]); err != nil {
			return err
		}
		// Singleton PK bounds this lookup; no horizon table scan is needed.
		return query("state_checkpoint", "singleton=1 AND horizon_sequence=?", parts[0])
	case "state_checkpoint":
		// No other capture adapter reads this singleton. Its outgoing retained
		// checkpoint/source relations are traversed by their actual readers above.
		return p.ctx.Err()
	default:
		return errErasureBasisDependencyUncovered
	}
}

func erasureBasisStateEffectImageDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if id.family != "state_effects" {
		return errErasureBasisDependencyUncovered
	}
	budgetScope := p.dependencyScope()
	defer budgetScope.close()
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	// State effects are immutable. For disappearance, retained target-first
	// relations supply the old edges. The final native row supplies new matches;
	// absence never invents an entity from an unrelated native row.
	entity := `project_scope=(SELECT project_scope FROM state_effects WHERE sequence=?) AND kind=(SELECT kind FROM state_effects WHERE sequence=?) AND entity_id=(SELECT entity_id FROM state_effects WHERE sequence=?)`
	args := []any{parts[0], parts[0], parts[0]}
	if err := erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: "state_projection", predicate: entity}, args, emit); err != nil {
		return err
	}
	if err := erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: "state_retention_views", index: "erasure_basis_state_views_entity", predicate: entity + " AND horizon_sequence>=?"}, append(args, parts[0]), emit); err != nil {
		return err
	}
	// StateRetention counts distinct accepted entities, even if the corresponding
	// view is missing. Selecting only matching views silently loses this absence
	// dependency. The INTEGER PRIMARY KEY gives a bounded horizon range seek.
	return erasureBasisAuthorityBudgetQuery(p, budgetScope, erasureBasisInverseQuery{output: "state_retention_checkpoints", predicate: "horizon_sequence>=?"}, []any{parts[0]}, emit)
}
