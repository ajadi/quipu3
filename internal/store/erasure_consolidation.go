package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type consolidationReference struct {
	GroupID string `json:"group_id"`
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type erasureConsolidationBinding struct {
	Kind, Principal, ID, Fingerprint, Namespace, Digest, SourceRefs string
	JobID                                                           string
	CandidateDigest, Command                                        sql.NullString
	Applied                                                         bool
}

func erasureConsolidationID(principal, kind, id string) string {
	return consolidationIdentity(principal, id, "", "erasure:consolidation_"+kind)
}

// The manifest retains a second, immutable identity projection. Comparing the
// complete indexed projection detects a missing/rebound index row without
// reading the request, candidate, application or selection receipt.
func consolidationReferences(ctx context.Context, tx *sql.Tx, kind, principal, id string) (string, []consolidationReference, error) {
	var manifest string
	if err := tx.QueryRowContext(ctx, `SELECT source_refs FROM consolidation_reference_sets
	 WHERE copy_kind=? AND principal=? AND copy_id=?`, kind, principal, id).Scan(&manifest); err != nil {
		return "", nil, erasureNotFound()
	}
	if len(manifest) > 131072 {
		return "", nil, erasureBound()
	}
	rows, err := tx.QueryContext(ctx, `SELECT group_id,source_kind,source_id,source_version FROM consolidation_references
	 WHERE copy_kind=? AND principal=? AND copy_id=? ORDER BY group_id,source_kind,source_id,source_version LIMIT 513`, kind, principal, id)
	if err != nil {
		return "", nil, err
	}
	var refs []consolidationReference
	for rows.Next() {
		var r consolidationReference
		if err = rows.Scan(&r.GroupID, &r.Kind, &r.ID, &r.Version); err != nil {
			break
		}
		refs = append(refs, r)
		if len(refs) > 512 {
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
	if len(refs) == 0 || string(raw) != manifest {
		return "", nil, erasureNotFound()
	}
	request := consolidation.Request{Operation: consolidation.Operation, ID: id,
		Handler: consolidation.HandlerRef{ID: "reference-validation", Version: 1}, ConfigurationRevision: "reference-validation"}
	for _, r := range refs {
		if len(request.Groups) == 0 || request.Groups[len(request.Groups)-1].ID != r.GroupID {
			request.Groups = append(request.Groups, consolidation.Group{ID: r.GroupID})
		}
		g := &request.Groups[len(request.Groups)-1]
		g.Sources = append(g.Sources, consolidation.Source{Kind: r.Kind, ID: r.ID, Version: r.Version})
	}
	// The request projection can repeat a group identifier per source; the
	// authoritative request-size check already ran at publication/migration.
	if consolidation.ValidateRequest(request, false) != nil {
		return "", nil, erasureNotFound()
	}
	return manifest, refs, nil
}

func (p *erasureSeeds) consolidationCopy(ctx context.Context, tx *sql.Tx, kind, principal, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"consolidation_" + kind, erasureConsolidationID(principal, kind, id), 1}
	if _, found := p.objects[key]; found {
		return key, nil
	}
	b := erasureConsolidationBinding{Kind: kind, Principal: principal, ID: id}
	var err error
	if kind == "plan" {
		err = tx.QueryRowContext(ctx, `SELECT fingerprint,plan_digest,job_id,candidate_digest,application_command,application_command IS NOT NULL
		 FROM consolidation_plans WHERE principal=? AND consolidation_id=?`, principal, id).
			Scan(&b.Fingerprint, &b.Digest, &b.JobID, &b.CandidateDigest, &b.Command, &b.Applied)
	} else if kind == "selection" {
		err = tx.QueryRowContext(ctx, `SELECT fingerprint,namespace,receipt_digest
		 FROM consolidation_selections WHERE principal=? AND selection_id=?`, principal, id).
			Scan(&b.Fingerprint, &b.Namespace, &b.Digest)
	} else {
		return key, erasureNotFound()
	}
	if err != nil || !scopepolicy.Text(principal) || len(principal) > 128 || !validSHA256(b.Fingerprint) || !validSHA256(b.Digest) ||
		(kind == "selection" && !validSHA256(b.Namespace)) || (kind == "plan" && domain.ValidateID(b.JobID) != nil) ||
		(b.CandidateDigest.Valid && !validSHA256(b.CandidateDigest.String)) ||
		(b.Command.Valid && (domain.ValidateID(b.Command.String) != nil || !b.CandidateDigest.Valid)) {
		return key, erasureNotFound()
	}
	var refs []consolidationReference
	b.SourceRefs, refs, err = consolidationReferences(ctx, tx, kind, principal, id)
	if err != nil {
		return key, err
	}
	seen := map[consolidation.Source]bool{}
	for _, r := range refs {
		source := consolidation.Source{Kind: r.Kind, ID: r.ID, Version: r.Version}
		if seen[source] {
			continue
		}
		seen[source] = true
		if err = p.operationalAuthority(ctx, tx, r.Kind, r.ID, int64(r.Version)); err != nil {
			return key, err
		}
	}
	var job erasureObjectKey
	if kind == "plan" {
		var owner, command string
		err = tx.QueryRowContext(ctx, `SELECT principal,idempotency_key FROM maintenance_jobs WHERE job_id=?`, b.JobID).Scan(&owner, &command)
		if err != nil && err != sql.ErrNoRows {
			return key, err
		}
		if err == nil {
			if owner != principal || command != "consolidation:"+id {
				return key, erasureNotFound()
			}
			if job, err = p.operationalJob(ctx, tx, b.JobID); err != nil {
				return key, err
			}
		}
	}
	key, err = p.addObject(key.Kind, key.ID, key.Revision, b)
	if err == nil && job.ID != "" {
		err = p.addEdge(key, job)
	}
	return key, err
}

func (p *erasureSeeds) consolidationCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if !p.consolidationChecked {
		var missing int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		 SELECT 1 FROM consolidation_plans p WHERE NOT EXISTS(SELECT 1 FROM consolidation_reference_sets r
		  WHERE r.copy_kind='plan' AND r.principal=p.principal AND r.copy_id=p.consolidation_id)
		 UNION ALL SELECT 1 FROM consolidation_selections p WHERE NOT EXISTS(SELECT 1 FROM consolidation_reference_sets r
		  WHERE r.copy_kind='selection' AND r.principal=p.principal AND r.copy_id=p.selection_id))`).Scan(&missing); err != nil {
			return err
		}
		if missing != 0 {
			return erasureNotFound()
		}
		p.consolidationChecked = true
	}
	if !slices.Contains([]string{"evidence", "assertion"}, from.Kind) {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.copy_kind,p.principal,p.copy_id FROM consolidation_reference_sets p
	 WHERE EXISTS(SELECT 1 FROM consolidation_references r WHERE r.copy_kind=p.copy_kind
	  AND r.principal=p.principal AND r.copy_id=p.copy_id AND r.source_kind=?1 AND r.source_id=?2 AND r.source_version=?3)
	 OR EXISTS(SELECT 1 FROM json_each(p.source_refs) r WHERE json_extract(r.value,'$.kind')=?1
	  AND json_extract(r.value,'$.id')=?2 AND json_extract(r.value,'$.version')=?3)
	 ORDER BY p.copy_kind,p.principal,p.copy_id LIMIT ?4`, from.Kind, from.ID, from.Revision, domain.ErasureMaxObjects+1)
	if err != nil {
		return err
	}
	var copies [][3]string
	for rows.Next() {
		var copy [3]string
		if err = rows.Scan(&copy[0], &copy[1], &copy[2]); err != nil {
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
		key, err := p.consolidationCopy(ctx, tx, copy[0], copy[1], copy[2])
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}
