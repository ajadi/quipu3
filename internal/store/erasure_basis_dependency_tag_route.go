package store

import "context"

// publishTagChangesUsing is the concrete conditional producer entrypoint. The
// existing native observer supplies dirty keys; callers supply no affected set.
func (p *erasureBasisPublication) publishTagChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) error {
	return p.publishDependencyUsing(admit, erasureBasisTagDependencyRegistry())
}

// erasureBasisTagDependencyRegistry supports native tag edits with an unchanged
// existing Atom head. It deliberately refuses head writes and reached redaction
// markers; it is not an all-family activation certificate. A conditional rule
// must refuse every unsupported branch before any publication admission.
func erasureBasisTagDependencyRegistry() erasureBasisDependencyRegistry {
	return erasureBasisDependencyRegistry{
		"atom_tags": {complete: true, selectors: []erasureBasisDependencySelector{erasureBasisTagDependents}},
		"atoms":     {complete: true, selectors: []erasureBasisDependencySelector{erasureBasisUnchangedAtomHead}},
	}
}

func erasureBasisTagDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil || id.family != "atom_tags" {
		return errErasureBasisDependencyUncovered
	}
	// AtomChildren reads tag identity membership. The old and final input key
	// both identify its parent, even after DELETE or replacement.
	if err = p.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: "atoms", predicate: "id=?"}, []any{parts[0]}, emit); err != nil {
		return err
	}
	// RedactionNative validates absence by (atom_id,rowid). Enumerating every
	// marker for this atom covers old rowids too, without relying on a now-deleted
	// tag row or copying its rowid from a caller. Any reached marker fails closed.
	return p.dependencyNativeInverseQuery(erasureBasisInverseQuery{output: "erasure_atom_redactions", predicate: "copy_kind='atom_tag' AND copy_id=?"}, []any{parts[0]}, emit)
}

func erasureBasisUnchangedAtomHead(p *erasureBasisPublication, id erasureBasisPublicationIdentity, _ func(erasureBasisPublicationIdentity) error) error {
	// This branch permits only derived AtomChildren relation edits. Every native
	// Atom head write needs the full head-reader inverse registry and is refused.
	dirty, err := p.identities()
	if err != nil {
		return err
	}
	for _, changed := range dirty {
		if changed.family == id.family && changed.key == id.key {
			return errErasureBasisDependencyUncovered
		}
	}
	_, fact, include, err := p.capture(id, 1)
	if err != nil {
		return err
	}
	if !include {
		return errErasureBasisDependencyUncovered
	}
	var revision int64
	var hash, disposition string
	err = p.exec.QueryRowContext(p.ctx, `SELECT native_revision,metadata_hash,disposition FROM erasure_basis_facts WHERE family=? AND native_key=? AND sequence<? ORDER BY sequence DESC LIMIT 1`, id.family, id.key, p.sequence).Scan(&revision, &hash, &disposition)
	if err != nil || disposition != "live" || revision != fact.NativeRevision || hash != fact.MetadataHash {
		return errErasureBasisDependencyUncovered
	}
	// Other native adapters read AtomHead, rather than AtomChildren's tag set.
	// Its verified prior metadata and revision are unchanged on this route.
	return p.ctx.Err()
}
