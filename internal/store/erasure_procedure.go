package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// A procedure is one erasure object covering its entire immutable history.
// The retained digest binds that history without hydrating recipe content.
func (p *erasureSeeds) procedure(ctx context.Context, tx *sql.Tx, target domain.ErasureTarget) error {
	if err := erasureIdentityAvailable(ctx, tx, "procedure", target.ID); err != nil {
		return err
	}
	_, err := p.procedureObject(ctx, tx, target.ID, target.ExpectedRevision)
	return err
}

func (p *erasureSeeds) procedureObject(ctx context.Context, tx *sql.Tx, id string, revision int64) (erasureObjectKey, error) {
	key := erasureObjectKey{"procedure", id, revision}
	if _, found := p.objects[key]; found {
		return key, nil
	}
	var members, history string
	var head, created, versions, commands, first, last int64
	err := tx.QueryRowContext(ctx, `SELECT r.memberships,r.history_sha256,r.head_revision,r.created_at,
	 (SELECT count(*) FROM procedure_versions WHERE candidate_id=r.candidate_id),
	 (SELECT count(*) FROM procedure_commands WHERE candidate_id=r.candidate_id),
	 (SELECT coalesce(min(revision),0) FROM procedure_versions WHERE candidate_id=r.candidate_id),
	 (SELECT coalesce(max(revision),0) FROM procedure_versions WHERE candidate_id=r.candidate_id)
	 FROM procedure_records r WHERE r.candidate_id=?`, id).
		Scan(&members, &history, &head, &created, &versions, &commands, &first, &last)
	if err != nil || domain.ValidateID(id) != nil || revision != head || head < 1 || head > 32 ||
		created < 1 || !validSHA256(history) || versions != head || commands != head || first != 1 || last != head {
		return key, erasureNotFound()
	}
	if err = p.structuredAuthority("procedure", id, members, head); err != nil {
		return key, err
	}
	computed := strings.Repeat("0", 64)
	for rev := int64(1); rev <= head; rev++ {
		var payloadHash, fingerprint string
		var recorded int64
		err = tx.QueryRowContext(ctx, `SELECT v.payload_sha256,c.command_fingerprint,v.recorded_at
		 FROM procedure_versions v JOIN procedure_commands c ON c.candidate_id=v.candidate_id AND c.revision=v.revision
		 WHERE v.candidate_id=? AND v.revision=? AND c.recorded_at=v.recorded_at`, id, rev).
			Scan(&payloadHash, &fingerprint, &recorded)
		if err != nil || !validSHA256(payloadHash) || !validSHA256(fingerprint) || recorded < created {
			return key, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
		var deps []erasureObjectKey
		err = erasureRows(ctx, tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM procedure_dependencies
		 WHERE candidate_id=? AND revision=? ORDER BY dependency_kind,dependency_id,dependency_revision`, maxProcedureDependencies, func(rows *sql.Rows) error {
			var d erasureObjectKey
			if e := rows.Scan(&d.Kind, &d.ID, &d.Revision); e != nil {
				return e
			}
			deps = append(deps, d)
			return nil
		}, id, rev)
		if err != nil {
			return key, err
		}
		canonical, digest, err := procedureDependencyBinding(deps)
		if err != nil || !slices.Equal(deps, canonical) {
			return key, erasureNotFound()
		}
		computed = knowledgeHash([]byte(computed + payloadHash + fingerprint + digest))
		for _, d := range deps {
			if err = p.procedureContributor(ctx, tx, d); err != nil {
				return key, err
			}
		}
	}
	if computed != history {
		return key, erasureNotFound()
	}
	return p.addObject("procedure", id, head, struct {
		Memberships, History        string
		Created, Versions, Commands int64
	}{members, history, created, versions, commands})
}

func (p *erasureSeeds) procedureContributor(ctx context.Context, tx *sql.Tx, d erasureObjectKey) error {
	switch d.Kind {
	case "selection":
		_, _, err := p.selectionMetadata(ctx, tx, d.ID)
		return err
	case "selection_event":
		return p.operationalAuthority(ctx, tx, "evidence", d.ID, 1)
	case "usage_outcome":
		_, err := p.usageOutcomeAuthority(ctx, tx, d.ID)
		return err
	case "episode":
		var members string
		var head int64
		if err := tx.QueryRowContext(ctx, `SELECT e.memberships,h.revision FROM episodes e
		 JOIN episode_heads h ON h.episode_id=e.episode_id WHERE e.episode_id=?`, d.ID).Scan(&members, &head); err != nil {
			return err
		}
		if d.Revision > head || head > domain.MaxEpisodeEntries+1 {
			return erasureNotFound()
		}
		// Episode membership authority has a stable revision-1 identity; the
		// exact retained content revision remains in the history digest.
		return p.structuredAuthority("episode", d.ID, members, 1)
	default:
		return p.operationalAuthority(ctx, tx, d.Kind, d.ID, d.Revision)
	}
}

// Only the first deterministic discovery adds an edge. All historical copies
// belong to the same terminal identity, avoiding version-dependent fan-out.
func (p *erasureSeeds) procedureCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if from.Kind == "procedure" {
		return nil
	}
	deps, err := erasureDependencies(ctx, tx, `SELECT DISTINCT r.candidate_id,r.head_revision
	 FROM procedure_dependencies d JOIN procedure_records r ON r.candidate_id=d.candidate_id
	 WHERE d.dependency_kind=? AND d.dependency_id=? AND d.dependency_revision=?
	 ORDER BY r.candidate_id,r.head_revision`, from.Kind, from.ID, from.Revision)
	if err != nil {
		return err
	}
	if len(deps) > 128 {
		return erasureBound()
	}
	for _, d := range deps {
		key := erasureObjectKey{"procedure", d.id, d.revision}
		if _, found := p.objects[key]; found {
			continue
		}
		key, err = p.procedureObject(ctx, tx, d.id, d.revision)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}
