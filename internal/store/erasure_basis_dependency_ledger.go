package store

import (
	"context"
)

// Compose preserves ownership of independently reviewed native routes. These
// entries cover only the initial ledger INSERT performed by recordErasure;
// neither the issuance-authority tables nor a caller-supplied closure is a fact
// provider. The caller must hold the separate verified enrolled-cut capability.
func erasureBasisComposeInitialLedgerRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	// The trusted private base owns the shared epoch predicate and its grant/event
	// inverses. Preserve it rather than replacing a reviewed selector here.
	policy, ok := base["policy_state"]
	if !ok || !policy.complete || len(policy.selectors) == 0 {
		return nil, errErasureBasisDependencyUncovered
	}
	for _, selector := range policy.selectors {
		if selector == nil {
			return nil, errErasureBasisDependencyUncovered
		}
	}
	out := make(erasureBasisDependencyRegistry, len(base)+6)
	for family, rule := range base {
		out[family] = rule
	}
	for _, family := range []string{"erasure_atom_roots", "erasure_objects", "erasure_edges", "erasure_authorities", "erasure_gc", "erasure_receipts"} {
		if prior, exists := out[family]; exists && (prior.complete || len(prior.selectors) != 0) {
			return nil, errErasureBasisDependencyUncovered
		}
		out[family] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisInitialLedgerDependents}}
	}
	return out, nil
}

func (p *erasureBasisPublication) publishInitialLedgerUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeInitialLedgerRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

// Native provenance is required even for a key reached through an inverse:
// emit must not upgrade a computed identity into an observed INSERT.
func erasureBasisInitialLedgerInsert(p *erasureBasisPublication, id erasureBasisPublicationIdentity) error {
	dirty, err := p.identities()
	if err != nil {
		return err
	}
	found := false
	for _, actual := range dirty {
		if actual.family == id.family && actual.key == id.key && actual.inserted {
			found = true
			break
		}
	}
	if !found {
		return errErasureBasisDependencyUncovered
	}
	var prior int
	err = p.exec.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_facts WHERE family=? AND native_key=? AND sequence<?)`, id.family, id.key, p.sequence).Scan(&prior)
	if err != nil {
		return err
	}
	if prior != 0 {
		return errErasureBasisDependencyUncovered
	}
	return p.ctx.Err()
}

func erasureBasisInitialLedgerDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if err := erasureBasisInitialLedgerInsert(p, id); err != nil {
		return err
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil {
		return err
	}
	if id.family != "erasure_receipts" {
		// Receipt identity is a UNIQUE native access path. Missing/deleted native
		// child rows cannot pass capture and the observed-INSERT check above.
		if err = p.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: "erasure_receipts", predicate: "receipt_id=?"}, []any{parts[0]}, emit); err != nil {
			return err
		}
		if id.family == "erasure_objects" {
			// These families have embedded receipt/seal readers in addition to
			// FK-bound redaction markers. Their inverse routes are not claimed here.
			switch parts[1] {
			case "working_context", "procedure", "usage_outcome", "solo_payload":
				return errErasureBasisDependencyUncovered
			}
		}
		return p.ctx.Err()
	}
	// Scalar receipt_id is bounded before hydration. Receipt capture has already
	// checked its canonical closure and all native FK/identity predicates.
	var receipt string
	if err = p.exec.QueryRowContext(p.ctx, `SELECT CASE WHEN length(CAST(receipt_id AS BLOB))=36 THEN receipt_id END FROM erasure_receipts WHERE sequence=?`, parts[0]).Scan(&receipt); err != nil {
		return err
	}
	// Receipt-prefix PKs cover its closure/root readers, including roots that
	// this initial atom route does not support: those are emitted and refused,
	// never silently omitted. No native copy view or whole-family scan is used.
	for _, family := range []string{"erasure_atom_roots", "erasure_source_roots", "erasure_working_context_roots", "erasure_procedure_roots", "erasure_objects", "erasure_edges", "erasure_authorities", "erasure_gc"} {
		if err = p.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: family, predicate: "receipt_id=?"}, []any{receipt}, emit); err != nil {
			return err
		}
	}
	// Every native marker has an immediate FK to this new receipt (and its
	// object). It could not exist at the verified prior cut. A marker inserted
	// after this receipt in the current transaction is independently dirty and
	// requires its own registry rule; missing routes fail before admission.
	return p.ctx.Err()
}
