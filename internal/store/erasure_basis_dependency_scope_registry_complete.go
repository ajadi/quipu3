package store

import (
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

// Closed predecessor composition: no caller-supplied incomplete registry can
// acquire completeness by passing only the final memberships selector.
func erasureBasisProductionScopeRegistryRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionCoreIdentityRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	rule, ok := out["scope_registry"]
	if !ok || rule.complete {
		return nil, errErasureBasisDependencyUncovered
	}
	inherited := append([]erasureBasisDependencySelector(nil), rule.selectors...)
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
		return erasureBasisScopeRegistryCollect(p, id, inherited, emit)
	}}
	rule.complete = true
	out["scope_registry"] = rule
	if _, err = erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

type erasureBasisScopeVisit struct {
	id     erasureBasisPublicationIdentity
	wanted bool
}

// One cumulative budget includes the root, inherited frontier, all inspected
// ledger owners (even nonmatches), and conservative JSON hydration/decode cost.
// No caller emission occurs until both inherited and memberships routes pass.
func erasureBasisScopeRegistryCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, selectors []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if root.family != "scope_registry" {
		return errErasureBasisDependencyUncovered
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key)
	if err != nil {
		return err
	}
	scope := parts[0].(string)
	// 058/062 authority memberships cannot change or disappear. An observed old
	// image cannot be replaced by the final row while proving this inverse.
	for _, m := range p.observer.rows {
		if m.Family == "erasure_authorities" && m.OldKey != "" {
			return errErasureBasisDependencyUncovered
		}
	}
	visits := []erasureBasisScopeVisit{}
	seen := map[string]int{}
	budgetScope := p.dependencyScope()
	defer budgetScope.close()
	charge := budgetScope.charge
	add := func(id erasureBasisPublicationIdentity, wanted bool) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key); err != nil {
			return err
		}
		if _, ok := erasureBasisCaptureAdapter(id.family); !ok {
			return errErasureBasisCaptureUnsupported
		}
		key := id.family + "\x00" + id.key
		if index, ok := seen[key]; ok {
			visits[index].wanted = visits[index].wanted || wanted
			return nil
		}
		if len(visits) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := charge(int64(224 + len(key))); err != nil {
			return err
		}
		id.inserted = false
		seen[key] = len(visits)
		visits = append(visits, erasureBasisScopeVisit{id, wanted})
		return nil
	}
	if err = add(root, false); err != nil {
		return err
	}
	for _, selector := range selectors {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		nestedErr := budgetScope.inherit(selector, root, func(id erasureBasisPublicationIdentity) error { return add(id, true) })
		if nestedErr != nil {
			return nestedErr
		}
	}
	// Primary-key bounded unfiltered scan, not an unbounded JSON filter. The
	// native cursor validates SQLite PK storage types and proves exhaustion.
	{
		// Scalar/key cursor scratch and callback-retained identities overlap.
		scratch := budgetScope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := charge(scratch); err != nil {
			return err
		}
		cursorPublication, cursorObserver := *p, *p.observer
		cursorPublication.observer = &cursorObserver
		cursorObserver.maxBytes = int(scratch)
		err = cursorPublication.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: "erasure_authorities", predicate: "1"}, nil, func(id erasureBasisPublicationIdentity) error { return add(id, false) })
		budgetScope.release(scratch)
		if err != nil {
			return err
		}
	}
	// The scalar cursor is closed before exact-PK hydration; no nested live rows.
	for index := range visits {
		id := visits[index].id
		if id.family != "erasure_authorities" {
			continue
		}
		args, e := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
		if e != nil {
			return e
		}
		const where = ` FROM erasure_authorities WHERE receipt_id=? AND subject_kind=? AND subject_id=? AND subject_revision=?`
		var kindJSON, kindHash string
		var size, hashSize int64
		if e = p.exec.QueryRowContext(p.ctx, `SELECT typeof(memberships),length(CAST(memberships AS BLOB)),typeof(binding_hash),length(CAST(binding_hash AS BLOB))`+where, args...).Scan(&kindJSON, &size, &kindHash, &hashSize); e != nil {
			return e
		}
		if kindJSON != "text" || kindHash != "text" || size < 2 || size > 65536 || hashSize != 64 {
			return errErasureBasisLedger
		}
		// Includes retained bytes, []byte copy, decoder strings/slice and canonical
		// re-encoding. Bound before copying even the next owner's JSON into Go.
		if e = charge(512 + 8*size + hashSize); e != nil {
			return e
		}
		var raw, binding string
		if e = p.exec.QueryRowContext(p.ctx, `SELECT memberships,binding_hash`+where, args...).Scan(&raw, &binding); e != nil {
			return e
		}
		if int64(len(raw)) != size || int64(len(binding)) != hashSize {
			return errErasureBasisLedger
		}
		scopes, e := erasureBasisScopeAuthorityMemberships(args, raw, binding)
		if e != nil {
			return e
		}
		if slices.Contains(scopes, scope) {
			visits[index].wanted = true
		}
	}
	if err = p.ctx.Err(); err != nil {
		return err
	}
	for _, visit := range visits[1:] {
		if visit.wanted {
			if err = emit(visit.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Same signed tuple as the authoritative ledger reader. Scope existence is
// deliberately not required: an absent registry address is itself a native
// negative dependency. The capture adapter still performs its full validation.
func erasureBasisScopeAuthorityMemberships(parts []any, raw, binding string) ([]string, error) {
	subject := erasureObjectKey{Kind: parts[1].(string), ID: parts[2].(string), Revision: parts[3].(int64)}
	if subject.Revision < 1 || len(subject.ID) > 1024 || domain.ValidateID(subject.ID) != nil || !validSHA256(binding) {
		return nil, errErasureBasisLedger
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return nil, err
	}
	if subject.Kind == "atom" && len(scopes) != 0 || subject.Kind != "atom" && (len(scopes) < 1 || len(scopes) > 16) {
		return nil, errErasureBasisLedger
	}
	canonical := scopes
	if len(scopes) > 0 {
		var err error
		canonical, err = knowledgeScopes(raw)
		if err != nil || !slices.Equal(canonical, scopes) {
			return nil, errErasureBasisLedger
		}
	}
	if subject.Kind == "atom" && len(canonical) == 0 {
		canonical = nil
	}
	body, err := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{subject, canonical})
	if err != nil {
		return nil, err
	}
	if knowledgeHash(body) != binding {
		return nil, errErasureBasisLedger
	}
	return scopes, nil
}
