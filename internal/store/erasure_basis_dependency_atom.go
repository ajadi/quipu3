package store

import (
	"context"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The four leaf families have no native readers outside Atom and the two
// profile/tag scrub equations. Atoms/events and registry sources retain their
// existing completeness: other adapters also read them.
func erasureBasisComposeAtomRegistry(base erasureBasisDependencyRegistry, guards *guardProjectionSession) (erasureBasisDependencyRegistry, error) {
	if base == nil || guards == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+10)
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"atom_tags", "atom_value_profiles", "atom_memberships", "membership_events"} {
		if prior := out[family]; prior.complete || len(prior.selectors) != 0 {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{guards.atomDependents}}
	}
	for _, family := range []string{"atoms", "events", "object_guards", "scopes", "scope_registry", "erasure_atom_redactions"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, guards.atomDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishAtomChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry, guards *guardProjectionSession) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeAtomRegistry(base, guards)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func (d *guardProjectionSession) atomDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if d == nil || p == nil || p.ctx == nil || p.exec != d.exec || p.ctx != d.ctx || p.observer == nil || emit == nil {
		return errErasureBasisDependencyUncovered
	}
	if err := d.live(); err != nil {
		return err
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
	owner := func(atom any) error { return query("atoms", "", "id=?", atom) }
	markers := func(kind string, atom any) error {
		return query("erasure_atom_redactions", "", "copy_kind=? AND copy_id=?", kind, atom)
	}
	switch id.family {
	case "atoms":
		// AtomHead is read by each historical event/audit as well as current
		// children. A head change can invalidate an unchanged child fact.
		for _, family := range []string{"events", "atom_tags", "atom_value_profiles", "atom_memberships", "membership_events", "object_guards"} {
			if err := query(family, "", "atom_id=?", parts[0]); err != nil {
				return err
			}
		}
		for _, kind := range []string{"atom", "atom_profile", "atom_tag", "atom_embedding", "atom_vec", "atom_fts", "atom_legacy_fts"} {
			if err := markers(kind, parts[0]); err != nil {
				return err
			}
		}
		return d.dependents(p, id, emit) // Authenticated Guard075 endpoint/source inverses.
	case "events":
		// Guard075 rejects old event images before any final-only tuple can be
		// mistaken for old/final coverage. Its indexed source inverse closes first.
		if err := d.dependents(p, id, emit); err != nil {
			return err
		}
		if err := query("atoms", "", "id=(SELECT atom_id FROM events WHERE id=?)", parts[0]); err != nil {
			return err
		}
		return markers("atom_event", parts[0])
	case "atom_tags":
		if err := owner(parts[0]); err != nil {
			return err
		}
		// A deleted tag no longer has a native rowid; select the bounded complete
		// copy-id cohort, including the absence equation for every retained rowid.
		return markers("atom_tag", parts[0])
	case "atom_value_profiles":
		if err := owner(parts[0]); err != nil {
			return err
		}
		return markers("atom_profile", parts[0])
	case "object_guards", "atom_memberships":
		return owner(parts[0]) // PK ownership survives DELETE; membership PK cannot UPDATE.
	case "membership_events":
		// The native schema makes audit immutable. Do not silently support old
		// images if a future writer/observer extends that schema.
		for _, mutation := range p.observer.rows {
			if mutation.Family == id.family && mutation.OldKey != "" && (mutation.OldKey == id.key || mutation.NewKey == id.key) {
				return errErasureBasisDependencyUncovered
			}
		}
		if p.observer.maxBytes < 4096 || p.observer.maxRows < 1 {
			return errErasureBasisMutationBudget
		}
		if err := budgetScope.charge(4096); err != nil {
			return err
		}
		var atom, scope string
		var revision int64
		// Bound and validate SQLite storage classes before the driver hydrates
		// source tuple scalars. A missing/ill-typed audit refuses, not empty coverage.
		err := p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN typeof(atom_id)='text' AND length(CAST(atom_id AS BLOB))=36 THEN atom_id END,CASE WHEN typeof(scope_id)='text' AND length(CAST(scope_id AS BLOB)) BETWEEN 1 AND 512 THEN scope_id END,CASE WHEN typeof(revision)='integer' AND revision>0 THEN revision END FROM membership_events WHERE event_id=?`, parts[0]).Scan(&atom, &scope, &revision)
		if err != nil {
			return err
		}
		if domain.ValidateID(atom) != nil || !scopepolicy.ScopeID(scope) {
			return errErasureBasisDependencyUncovered
		}
		if err = query("atom_memberships", "", "atom_id=? AND scope_id=? AND revision=?", atom, scope, revision); err != nil {
			return err
		}
		// Exact previous-revision address, including absent-to-present. No edge
		// to this newly inserted audit need have existed in the predecessor catalog.
		return query("membership_events", "", "atom_id=? AND scope_id=? AND revision=?+1", atom, scope, revision)
	case "scopes":
		if err := query("atoms", "atoms_scope", "scope_key=?", parts[0]); err != nil {
			return err
		}
		return query("events", "events_scope", "scope_key=?", parts[0])
	case "scope_registry":
		if err := query("atom_memberships", "memberships_scope_active", "scope_id=?", parts[0]); err != nil {
			return err
		}
		if err := query("membership_events", "erasure_basis_membership_events_scope", "scope_id=?", parts[0]); err != nil {
			return err
		}
		return d.dependents(p, id, emit)
	case "erasure_atom_redactions":
		switch parts[0].(string) {
		case "atom_event":
			return query("events", "", "id=?", parts[1])
		case "atom_profile":
			if err := query("atom_value_profiles", "", "atom_id=?", parts[1]); err != nil {
				return err
			}
		}
		return owner(parts[1])
	default:
		return errErasureBasisDependencyUncovered
	}
}
