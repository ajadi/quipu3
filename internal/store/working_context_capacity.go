package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

// Dependencies come exclusively from the authorized, metadata-only assembly.
// State sequences are not UUID revisions: resolve their retained intake proof
// instead of passing them through the generic structured-dependency decoder.
func workingContextDependencies(ctx context.Context, tx *sql.Tx, prepared workingContextPrepared) ([]erasureObjectKey, error) {
	set := map[erasureObjectKey]bool{}
	add := func(kind, id string, revision int64) error {
		if domain.ValidateID(id) != nil || revision < 1 {
			return knowledgeNotFound()
		}
		set[erasureObjectKey{kind, id, revision}] = true
		if len(set) > 512 {
			return erasureBound()
		}
		return nil
	}
	for _, metadata := range prepared.assembly.metadata {
		for _, m := range append([]knowledgeMetadata{metadata}, metadata.ancestors...) {
			if err := add("knowledge", m.id, int64(m.revision)); err != nil {
				return nil, err
			}
			for _, source := range m.sources {
				if err := add("assertion", source.ref.AssertionID, int64(source.ref.Version)); err != nil {
					return nil, err
				}
				if err := add("evidence", source.evidence, 1); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, section := range prepared.assembly.packet.Sections {
		if section.Graph != nil {
			for _, record := range section.Graph.Records {
				for _, id := range append([]string{record.Atom.ID}, record.Endpoints...) {
					object, found := prepared.snapshot.Objects[id]
					if !found || id == record.Atom.ID && object.Revision != record.Atom.Revision {
						return nil, knowledgeNotFound()
					}
					basis, err := prepared.snapshot.GraphObjectBasis(id)
					if err != nil {
						return nil, err
					}
					for _, contributor := range basis {
						if err = add("atom", contributor.ID, contributor.Revision); err != nil {
							return nil, err
						}
					}
				}
			}
		}
		view := section.State
		if view == nil || view.SourceSequence == 0 {
			continue
		}
		var receipt string
		if err := tx.QueryRowContext(ctx, `SELECT receipt_id FROM state_intake_identities WHERE sequence=?`, view.SourceSequence).Scan(&receipt); err != nil {
			return nil, err
		}
		identity, err := stateIntakeIdentity(ctx, tx, receipt)
		if err != nil {
			return nil, err
		}
		if identity.Sequence != view.SourceSequence || identity.Project != view.ProjectScope || identity.Kind != view.Kind || identity.Entity != view.EntityID || identity.Revision != view.Revision {
			return nil, knowledgeNotFound()
		}
		if err = add("state_effect", receipt, identity.Sequence); err != nil {
			return nil, err
		}
	}
	result := make([]erasureObjectKey, 0, len(set))
	for key := range set {
		result = append(result, key)
	}
	slices.SortFunc(result, erasureKeyOrder)
	return result, supersessionContextCurrent(ctx)
}

// Run after the admitted candidate rows have been tentatively inserted, before
// committing their reserved transaction. The real whole-history object then
// participates in discovery; CAS needs neither a second object nor a synthetic
// replacement proof. Any failure rolls back all candidate rows with the caller.
// No ERASE grant is required or evaluated, and closure metadata stays private.
func (s *Store) workingContextCapacity(ctx context.Context, tx *sql.Tx, id string, revision int64) error {
	if err := erasureRestoreAvailable(ctx, tx); err != nil {
		return err
	}
	if err := erasureIdentityAvailable(ctx, tx, "working_context", id); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT dependency_kind,dependency_id,dependency_revision
	 FROM working_context_dependencies WHERE context_id=?
	 ORDER BY dependency_kind,dependency_id,dependency_revision LIMIT ?`, id, domain.ErasureMaxObjects+1)
	if err != nil {
		return err
	}
	deps := []erasureObjectKey{}
	for rows.Next() {
		var key erasureObjectKey
		if err = rows.Scan(&key.Kind, &key.ID, &key.Revision); err != nil {
			break
		}
		deps = append(deps, key)
		if len(deps) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil {
		return err
	}
	p := erasureSeeds{objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}, snapshot: snapshot}
	sources := map[string]bool{}
	seedSource := func(assertion string) error {
		if sources[assertion] {
			return nil
		}
		if e := erasureIdentityAvailable(ctx, tx, "assertion", assertion); e != nil {
			return e
		}
		var head int64
		if e := tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=?`, assertion).Scan(&head); e != nil {
			return e
		}
		if e := p.source(ctx, tx, domain.ErasureTarget{Kind: "source_root", ID: assertion, ExpectedRevision: head}); e != nil {
			return e
		}
		sources[assertion] = true
		return nil
	}
	for _, dep := range deps {
		if domain.ValidateID(dep.ID) != nil || dep.Revision < 1 {
			return erasureNotFound()
		}
		if err = erasureIdentityAvailable(ctx, tx, dep.Kind, dep.ID); err != nil {
			return err
		}
		switch dep.Kind {
		case "knowledge":
			if dep.Revision > domain.MaxKnowledgeRevisions {
				return erasureNotFound()
			}
			m, e := loadKnowledgeMetadata(ctx, tx, dep.ID, int(dep.Revision))
			if e != nil {
				return e
			}
			for _, source := range m.sources {
				if e = seedSource(source.ref.AssertionID); e != nil {
					return e
				}
			}
			if _, e = p.structuredKnowledge(ctx, tx, erasureDependency{dep.ID, dep.Revision}); e != nil {
				return e
			}
		case "assertion", "evidence":
			var assertion string
			query := `SELECT assertion_id FROM assertion_versions WHERE assertion_id=? AND version=?`
			if dep.Kind == "evidence" {
				if dep.Revision != 1 {
					return erasureNotFound()
				}
				query = `SELECT assertion_id FROM assertion_versions WHERE evidence_id=? AND ?=1`
			}
			if err = tx.QueryRowContext(ctx, query, dep.ID, dep.Revision).Scan(&assertion); err != nil {
				return err
			}
			if err = seedSource(assertion); err != nil {
				return err
			}
		case "atom":
			object, found := snapshot.Objects[dep.ID]
			if !found || dep.Revision > object.Revision {
				return erasureNotFound()
			}
			if _, err = p.operationalAtom(ctx, tx, dep.ID); err != nil {
				return err
			}
			if _, found = p.objects[dep]; !found {
				return erasureNotFound()
			}
		case "state_effect":
			identity, e := stateIntakeIdentity(ctx, tx, dep.ID)
			if e != nil {
				return e
			}
			if identity.Sequence != dep.Revision {
				return erasureNotFound()
			}
			if e = erasureIdentityAvailable(ctx, tx, "evidence", dep.ID); e != nil {
				return e
			}
			var assertion string
			if e = tx.QueryRowContext(ctx, `SELECT assertion_id FROM assertion_versions WHERE evidence_id=?`, dep.ID).Scan(&assertion); e != nil {
				return e
			}
			if e = seedSource(assertion); e != nil {
				return e
			}
			if _, e = p.operationalState(ctx, tx, dep.ID); e != nil {
				return e
			}
		default:
			return erasureNotFound()
		}
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return err
	}
	if _, err = p.workingContextObject(ctx, tx, id, revision); err != nil {
		return err
	}
	if err = p.validateAuthority(ctx); err != nil {
		return err
	}
	if _, _, err = p.closure(); err != nil {
		return err
	}
	return supersessionContextCurrent(ctx)
}
