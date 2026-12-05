package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

// A context is one erasure object covering its entire immutable history.
// The retained digest binds that history without hydrating recipe content.
func (p *erasureSeeds) workingContext(ctx context.Context, tx *sql.Tx, target domain.ErasureTarget) error {
	if err := erasureIdentityAvailable(ctx, tx, "working_context", target.ID); err != nil {
		return err
	}
	_, err := p.workingContextObject(ctx, tx, target.ID, target.ExpectedRevision)
	return err
}

func (p *erasureSeeds) workingContextObject(ctx context.Context, tx *sql.Tx, id string, revision int64) (erasureObjectKey, error) {
	key := erasureObjectKey{"working_context", id, revision}
	if _, found := p.objects[key]; found {
		return key, nil
	}
	var members, history string
	var head, created, versions, commands, first, last int64
	err := tx.QueryRowContext(ctx, `SELECT r.memberships,r.history_sha256,r.head_revision,r.created_at,
	 (SELECT count(*) FROM working_context_versions WHERE context_id=r.context_id),
	 (SELECT count(*) FROM working_context_commands WHERE context_id=r.context_id),
	 (SELECT coalesce(min(revision),0) FROM working_context_versions WHERE context_id=r.context_id),
	 (SELECT coalesce(max(revision),0) FROM working_context_versions WHERE context_id=r.context_id)
	 FROM working_context_records r WHERE r.context_id=?`, id).
		Scan(&members, &history, &head, &created, &versions, &commands, &first, &last)
	if err != nil || domain.ValidateID(id) != nil || revision != head || head < 1 || head > 1024 ||
		created < 1 || !validSHA256(history) || versions != head || commands != head || first != 1 || last != head {
		return key, erasureNotFound()
	}
	if err = p.structuredAuthority("working_context", id, members, head); err != nil {
		return key, err
	}
	return p.addObject("working_context", id, head, struct {
		Memberships, History        string
		Created, Versions, Commands int64
	}{members, history, created, versions, commands})
}

// Only the first deterministic discovery adds an edge. All historical copies
// belong to the same terminal identity, avoiding version-dependent fan-out.
func (p *erasureSeeds) workingContextCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if from.Kind == "working_context" {
		return nil
	}
	deps, err := erasureDependencies(ctx, tx, `SELECT DISTINCT r.context_id,r.head_revision
	 FROM working_context_dependencies d JOIN working_context_records r ON r.context_id=d.context_id
	 WHERE d.dependency_kind=? AND d.dependency_id=? AND d.dependency_revision=?
	 ORDER BY r.context_id,r.head_revision`, from.Kind, from.ID, from.Revision)
	if err != nil {
		return err
	}
	if len(deps) > 128 {
		return erasureBound()
	}
	for _, d := range deps {
		key := erasureObjectKey{"working_context", d.id, d.revision}
		if _, found := p.objects[key]; found {
			continue
		}
		key, err = p.workingContextObject(ctx, tx, d.id, d.revision)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}
