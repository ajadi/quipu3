package store

import "strings"

// Cutover is a closed, conservative cohort. It deliberately does not narrow by
// final JSON membership: that would lose removed references and negative reads.
// Only the eight Cutover families become complete. Physical retained-ledger
// inputs retain all predecessor flags; unrelated consumers remain partial.
var erasureBasisCutoverCompleteFamilies = []string{
	"cutover_runs", "cutover_origins", "cutover_inputs", "cutover_receipts",
	"cutover_decisions", "cutover_commits", "cutover_receipt_reference_sets", "cutover_receipt_references",
}

func erasureBasisCutoverCompleteInput(family string) bool {
	for _, cutover := range erasureBasisCutoverCompleteFamilies {
		if cutover == family {
			return true
		}
	}
	switch family {
	case "erasure_retained_redactions", "erasure_receipts", "erasure_objects",
		"knowledge_selections", "selection_events", "consolidation_plans", "consolidation_selections", "knowledge_rebuild_plans":
		return true
	}
	return false
}

func erasureBasisProductionCutoverCompleteRegistry(guards *guardProjectionSession, policy *policyScopeProjection) (erasureBasisDependencyRegistry, error) {
	base, err := erasureBasisProductionCompositionCompleteRegistry(guards, policy)
	if err != nil {
		return nil, err
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		if erasureBasisCutoverCompleteInput(family) {
			inherited := rule.selectors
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
				return erasureBasisCutoverCompleteCollect(p, id, inherited, emit)
			}}
		}
		if _, native := erasureBasisCutoverSpecification(family); native {
			// Closed predecessor plus every native/external Cutover consumer below.
			rule.complete = true
		}
		out[family] = rule
	}
	if _, err := erasureBasisDependencyResidual(out); err != nil {
		return nil, err
	}
	return out, guards.ctx.Err()
}

func erasureBasisCutoverCompleteDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	return erasureBasisCutoverCompleteCollect(p, id, nil, emit)
}

func erasureBasisCutoverCompleteCollect(p *erasureBasisPublication, root erasureBasisPublicationIdentity, inherited []erasureBasisDependencySelector, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil {
		return errErasureBasisPublication
	}
	if p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	if !erasureBasisCutoverCompleteInput(root.family) {
		return errErasureBasisDependencyUncovered
	}
	if _, err := decodeErasureBasisNativeKey(p.ctx, root.family, root.key); err != nil {
		return err
	}
	scope := p.dependencyScope()
	defer scope.close()
	charge := scope.charge
	var frontier, cutover []erasureBasisPublicationIdentity
	seen := map[string]bool{root.family + "\x00" + root.key: true}
	if err := charge(int64(256 + len(root.family) + len(root.key))); err != nil {
		return err
	}
	add := func(id erasureBasisPublicationIdentity) error {
		if _, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key); err != nil {
			return err
		}
		key := id.family + "\x00" + id.key
		if seen[key] {
			return nil
		}
		if len(seen) >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := charge(int64(256 + len(key))); err != nil {
			return err
		}
		seen[key] = true
		id.inserted = false
		frontier = append(frontier, id)
		return nil
	}
	// Buffer even inherited emissions: malformed late tuples must not leak an
	// apparently authenticated earlier dependent through the composed selector.
	for _, selector := range inherited {
		if selector == nil {
			return errErasureBasisDependencyUncovered
		}
		nestedErr := scope.inherit(selector, root, add)
		if nestedErr != nil {
			return nestedErr
		}
	}
	for _, family := range append(append([]string(nil), erasureBasisCutoverCompleteFamilies...), "erasure_retained_redactions") {
		predicate := "1"

		// Scalar/key cursor scratch and callback-retained identities overlap.
		scratch := scope.remaining() / 2
		if scratch < 1024 {
			return errErasureBasisMutationBudget
		}
		if err := charge(scratch); err != nil {
			return err
		}
		cursorPublication, cursorObserver := *p, *p.observer
		cursorPublication.observer = &cursorObserver
		cursorObserver.maxBytes = int(scratch)
		cursorErr := cursorPublication.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: family, predicate: predicate}, nil, func(id erasureBasisPublicationIdentity) error {
			if len(cutover) >= p.observer.maxRows {
				return errErasureBasisMutationBudget
			}
			if err := charge(int64(128 + len(id.family) + len(id.key))); err != nil {
				return err
			}
			cutover = append(cutover, id)
			return add(id)
		})
		scope.release(scratch)
		if cursorErr != nil {
			return cursorErr
		}
	}
	// Every key cursor is exhausted and closed. Only compiled native columns
	// enter SQL. Account for the entire admitted raw image before any native
	// reader copies payloads; the row frontier has already bounded all scans.
	var payloadBytes int64
	for _, family := range append(append([]string(nil), erasureBasisCutoverCompleteFamilies...), "erasure_retained_redactions") {
		columns, predicate := "receipt_id,object_kind,object_id,object_revision,copy_kind,copy_id,copy_revision,address_a,address_b,address_c,address_d,payload_bytes,redacted_at", "1"
		if spec, ok := erasureBasisCutoverSpecification(family); ok {
			columns, predicate = spec.columns, "1"
		}
		terms := []string{}
		for _, column := range strings.Split(columns, ",") {
			terms = append(terms, "coalesce(length(CAST("+column+" AS BLOB)),0)")
		}
		var size int64
		if err := p.exec.QueryRowContext(p.ctx, "SELECT coalesce(sum("+strings.Join(terms, "+")+"),0) FROM "+family+" WHERE "+predicate).Scan(&size); err != nil {
			return err
		}
		if size < 0 || size > int64(p.observer.maxBytes)-payloadBytes {
			return errErasureBasisMutationBudget
		}
		payloadBytes += size
	}
	// Ledger native captures materialize this entire VIEW for their receipt,
	// including non-Cutover copy kinds. Bound its complete address image before
	// running those readers. The VIEW is not a mutation-observer family.
	var viewRows, viewBytes int64
	if err := p.exec.QueryRowContext(p.ctx, `SELECT count(*),coalesce(sum(
  512+coalesce(length(CAST(receipt_id AS BLOB)),0)+coalesce(length(CAST(object_id AS BLOB)),0)+
  coalesce(length(CAST(copy_id AS BLOB)),0)+coalesce(length(CAST(address_a AS BLOB)),0)+
  coalesce(length(CAST(address_b AS BLOB)),0)+coalesce(length(CAST(address_c AS BLOB)),0)+
  coalesce(length(CAST(address_d AS BLOB)),0)),0)
  FROM (SELECT * FROM erasure_retained_copies LIMIT ?)`, int64(p.observer.maxRows)+1).Scan(&viewRows, &viewBytes); err != nil {
		return err
	}
	if viewRows < 0 || viewRows > int64(p.observer.maxRows)-int64(len(seen)) || viewBytes < 0 || viewBytes > int64(p.observer.maxBytes)-payloadBytes {
		return errErasureBasisMutationBudget
	}
	payloadBytes += viewBytes
	n := int64(len(cutover))
	limit := int64(p.observer.maxBytes)
	// Charge has already established a positive limit. Bound n before adding,
	// then bound copies before constructing either multiplied coefficient.
	if n >= limit {
		return errErasureBasisMutationBudget
	}
	copies := n + 1
	if copies > limit/8192 {
		return errErasureBasisMutationBudget
	}
	// Division before multiplication prevents integer wrap. The bound charges
	// all cohort payloads for each native capture, including repeated parent
	// reads and canonical JSON plus retained-copy address hydration; fixed scalar scratch is
	// charged for the same repeated cohort. This is intentionally conservative.
	for _, term := range [][2]int64{{payloadBytes, 16 * copies}, {8192 * copies, copies}} {
		remaining := scope.remaining()
		if term[1] <= 0 || term[0] > remaining/term[1] {
			return errErasureBasisMutationBudget
		}
		if err := charge(term[0] * term[1]); err != nil {
			return err
		}
	}
	for _, id := range cutover {
		// Reuse actual Cutover and retained-ledger readers. This validates original
		// inventory ownership, alias/run/previous-commit bindings, negative
		// reference cardinalities, and independent first-redaction seals.
		if _, err := captureErasureBasisNativeUsing(p.ctx, p.exec, id.family, id.key); err != nil {
			return err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	for _, id := range frontier {
		if err := emit(id); err != nil {
			return err
		}
	}
	return nil
}
