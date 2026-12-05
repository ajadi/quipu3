package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type rebuildReference struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type erasureRebuildBinding struct {
	Principal, Command, Fingerprint, Target, Job, Digest, SourceRefs string
	Revision                                                         int64
	Proposal, Recorded                                               sql.NullInt64
}

func erasureRebuildID(principal, command string) string {
	return consolidationIdentity(principal, command, "", "erasure:knowledge_rebuild_plan")
}

func rebuildReferences(ctx context.Context, tx *sql.Tx, principal, command string) (string, []rebuildReference, error) {
	var manifest string
	if err := tx.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_sets
	 WHERE principal=? AND command_id=?`, principal, command).Scan(&manifest); err != nil {
		return "", nil, erasureNotFound()
	}
	if len(manifest) > 8192 {
		return "", nil, erasureBound()
	}
	rows, err := tx.QueryContext(ctx, `SELECT source_kind,source_id,source_revision FROM knowledge_rebuild_references
	 WHERE principal=? AND command_id=? ORDER BY source_kind,source_id,source_revision LIMIT 34`, principal, command)
	if err != nil {
		return "", nil, err
	}
	var refs []rebuildReference
	for rows.Next() {
		var r rebuildReference
		if err = rows.Scan(&r.Kind, &r.ID, &r.Revision); err != nil {
			break
		}
		if !slices.Contains([]string{"assertion", "knowledge"}, r.Kind) || domain.ValidateID(r.ID) != nil || r.Revision < 1 || r.Revision > domain.MaxKnowledgeRevisions {
			err = erasureNotFound()
			break
		}
		refs = append(refs, r)
		if len(refs) > 33 {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return "", nil, err
	}
	raw, _ := json.Marshal(refs)
	if len(refs) < 2 || string(raw) != manifest {
		return "", nil, erasureNotFound()
	}
	return manifest, refs, nil
}

func (p *erasureSeeds) rebuildCopy(ctx context.Context, tx *sql.Tx, principal, command string) (erasureObjectKey, error) {
	key := erasureObjectKey{"knowledge_rebuild_plan", erasureRebuildID(principal, command), 1}
	if _, found := p.objects[key]; found {
		return key, nil
	}
	b := erasureRebuildBinding{Principal: principal, Command: command}
	err := tx.QueryRowContext(ctx, `SELECT fingerprint,target_id,target_revision,job_id,plan_digest,proposal_revision,proposal_recorded
	 FROM knowledge_rebuild_plans WHERE principal=? AND command_id=?`, principal, command).
		Scan(&b.Fingerprint, &b.Target, &b.Revision, &b.Job, &b.Digest, &b.Proposal, &b.Recorded)
	if err != nil || !scopepolicy.Text(principal) || domain.ValidateID(command) != nil || domain.ValidateID(b.Target) != nil ||
		domain.ValidateID(b.Job) != nil || !validSHA256(b.Fingerprint) || !validSHA256(b.Digest) ||
		b.Revision < 1 || b.Revision > domain.MaxKnowledgeRevisions || b.Proposal.Valid != b.Recorded.Valid ||
		b.Proposal.Valid && (b.Proposal.Int64 != b.Revision+1 || b.Recorded.Int64 <= 0) {
		return key, erasureNotFound()
	}
	var refs []rebuildReference
	b.SourceRefs, refs, err = rebuildReferences(ctx, tx, principal, command)
	if err != nil {
		return key, err
	}
	if !slices.Contains(refs, rebuildReference{"knowledge", b.Target, b.Revision}) {
		return key, erasureNotFound()
	}
	for _, ref := range refs {
		if err = p.operationalAuthority(ctx, tx, ref.Kind, ref.ID, ref.Revision); err != nil {
			return key, err
		}
	}
	// Both retained target history and its live closure constrain authority.
	var head int64
	if err = tx.QueryRowContext(ctx, `SELECT revision FROM knowledge_heads WHERE knowledge_id=?`, b.Target).Scan(&head); err != nil {
		return key, err
	}
	if head != b.Revision {
		if err = p.operationalAuthority(ctx, tx, "knowledge", b.Target, head); err != nil {
			return key, err
		}
	}
	if b.Proposal.Valid {
		if err = p.operationalAuthority(ctx, tx, "knowledge", b.Target, b.Proposal.Int64); err != nil {
			return key, err
		}
	}
	var job erasureObjectKey
	var owner, idempotency string
	err = tx.QueryRowContext(ctx, `SELECT principal,idempotency_key FROM maintenance_jobs WHERE job_id=?`, b.Job).Scan(&owner, &idempotency)
	if err != nil && err != sql.ErrNoRows {
		return key, err
	}
	if err == nil {
		if owner != principal || idempotency != "knowledge-rebuild:"+command {
			return key, erasureNotFound()
		}
		if job, err = p.operationalJob(ctx, tx, b.Job); err != nil {
			return key, err
		}
	}
	key, err = p.addObject(key.Kind, key.ID, key.Revision, b)
	if err == nil && job.ID != "" {
		err = p.addEdge(key, job)
	}
	return key, err
}

func (p *erasureSeeds) rebuildCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if !p.rebuildChecked {
		var missing int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_rebuild_plans p
		 WHERE NOT EXISTS(SELECT 1 FROM knowledge_rebuild_reference_sets r
		 WHERE r.principal=p.principal AND r.command_id=p.command_id))`).Scan(&missing); err != nil {
			return err
		}
		if missing != 0 {
			return erasureNotFound()
		}
		p.rebuildChecked = true
	}
	if !slices.Contains([]string{"assertion", "knowledge", "maintenance_job"}, from.Kind) {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.principal,p.command_id FROM knowledge_rebuild_reference_sets p
	 WHERE EXISTS(SELECT 1 FROM knowledge_rebuild_references r WHERE r.principal=p.principal
	  AND r.command_id=p.command_id AND r.source_kind=?1 AND r.source_id=?2 AND r.source_revision=?3)
	 OR EXISTS(SELECT 1 FROM json_each(p.source_refs) r WHERE json_extract(r.value,'$.kind')=?1
	  AND json_extract(r.value,'$.id')=?2 AND json_extract(r.value,'$.revision')=?3)
	 OR (?1='maintenance_job' AND EXISTS(SELECT 1 FROM knowledge_rebuild_plans b
	  WHERE b.principal=p.principal AND b.command_id=p.command_id AND b.job_id=?2))
	 ORDER BY p.principal,p.command_id LIMIT ?4`, from.Kind, from.ID, from.Revision, domain.ErasureMaxObjects+1)
	if err != nil {
		return err
	}
	var copies [][2]string
	for rows.Next() {
		var copy [2]string
		if err = rows.Scan(&copy[0], &copy[1]); err != nil {
			break
		}
		copies = append(copies, copy)
		if len(copies) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, copy := range copies {
		key, err := p.rebuildCopy(ctx, tx, copy[0], copy[1])
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}
