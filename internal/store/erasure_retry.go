package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Only fixed metadata queries use this helper. Close their cursor before any
// dependent lookup; SQLite's transaction has a single physical connection.
func erasureRows(ctx context.Context, tx *sql.Tx, query string, limit int, scan func(*sql.Rows) error, args ...any) error {
	args = append(args, limit+1)
	rows, err := tx.QueryContext(ctx, query+" LIMIT ?", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		if count > limit {
			return erasureBound()
		}
		if err = scan(rows); err != nil {
			return err
		}
	}
	return errors.Join(rows.Err(), rows.Close(), supersessionContextCurrent(ctx))
}

func erasureReceiptRead(ctx context.Context, tx *sql.Tx, principal, command string) (*domain.ErasureReceipt, string, error) {
	var r domain.ErasureReceipt
	var fingerprint string
	var recorded int64
	var targets int
	err := tx.QueryRowContext(ctx, `SELECT version,core_id,sequence,receipt_id,command_id,policy_id,policy_version,policy_epoch,
	 target_count,object_count,edge_count,closure_fingerprint,recorded_at,command_fingerprint FROM erasure_receipts WHERE principal=? AND command_id=?`, principal, command).
		Scan(&r.Version, &r.CoreID, &r.Sequence, &r.ReceiptID, &r.CommandID, &r.PolicyID, &r.PolicyVersion, &r.PolicyEpoch,
			&targets, &r.ObjectCount, &r.EdgeCount, &r.ClosureFingerprint, &recorded, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if r.Version != 1 || domain.ValidateID(r.CoreID) != nil || domain.ValidateID(r.ReceiptID) != nil || r.Sequence < 1 || r.PolicyEpoch < 1 ||
		targets < 1 || targets > domain.ErasureMaxTargets || r.ObjectCount < 1 || r.ObjectCount > domain.ErasureMaxObjects ||
		r.EdgeCount < 0 || r.EdgeCount > domain.ErasureMaxEdges || !validSHA256(r.ClosureFingerprint) || !validSHA256(fingerprint) || recorded < 1 {
		return nil, "", erasureNotFound()
	}
	r.RecordedAt = time.UnixMicro(recorded).UTC()
	err = erasureRows(ctx, tx, `SELECT 'source_root',source_receipt_id,expected_version FROM erasure_source_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'atom',atom_id,expected_revision FROM erasure_atom_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'working_context',context_id,expected_revision FROM erasure_working_context_roots WHERE receipt_id=?1
	 UNION ALL SELECT 'procedure',candidate_id,expected_revision FROM erasure_procedure_roots WHERE receipt_id=?1 ORDER BY 1,2`, domain.ErasureMaxTargets,
		func(rows *sql.Rows) error {
			var target domain.ErasureTarget
			if err := rows.Scan(&target.Kind, &target.ID, &target.ExpectedRevision); err != nil {
				return err
			}
			r.Targets = append(r.Targets, target)
			return nil
		}, r.ReceiptID)
	if err != nil {
		return nil, "", err
	}
	if len(r.Targets) != targets {
		return nil, "", erasureNotFound()
	}
	_, err = domain.NormalizeErasure(domain.ErasureRequest{Version: r.Version, CommandID: r.CommandID, PolicyID: r.PolicyID, PolicyVersion: r.PolicyVersion, Targets: r.Targets})
	return &r, fingerprint, err
}

func (s *Store) erasureRetrySeeds(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, r domain.ErasureReceipt) (*erasureSeeds, erasureClosure, error) {
	var c erasureClosure
	snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil {
		return nil, c, err
	}
	if snapshot.CoreID != r.CoreID || snapshot.Epoch < r.PolicyEpoch {
		return nil, c, erasureNotFound()
	}
	p := &erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{},
		authority: map[string]bool{}, subjects: map[erasureObjectKey]erasureAuthority{}}
	err = erasureRows(ctx, tx, `SELECT object_kind,object_id,object_revision,binding_hash FROM erasure_objects WHERE receipt_id=?`, domain.ErasureMaxObjects,
		func(rows *sql.Rows) error {
			var object erasureObject
			if err := rows.Scan(&object.Kind, &object.ID, &object.Revision, &object.BindingHash); err != nil {
				return err
			}
			if object.ID == "" || len(object.ID) > 256 || object.Revision < 1 || !validSHA256(object.BindingHash) {
				return erasureNotFound()
			}
			p.objects[object.erasureObjectKey] = object
			return nil
		}, r.ReceiptID)
	if err != nil {
		return nil, c, err
	}
	err = erasureRows(ctx, tx, `SELECT parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision FROM erasure_edges WHERE receipt_id=?`, domain.ErasureMaxEdges,
		func(rows *sql.Rows) error {
			var edge erasureEdge
			if err := rows.Scan(&edge.From.Kind, &edge.From.ID, &edge.From.Revision, &edge.To.Kind, &edge.To.ID, &edge.To.Revision); err != nil {
				return err
			}
			return p.addEdge(edge.From, edge.To)
		}, r.ReceiptID)
	if err != nil {
		return nil, c, err
	}
	err = erasureRows(ctx, tx, `SELECT subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE receipt_id=?`, domain.ErasureMaxObjects,
		func(rows *sql.Rows) error {
			var subject erasureAuthority
			var members string
			if err := rows.Scan(&subject.Kind, &subject.ID, &subject.Revision, &members, &subject.BindingHash); err != nil {
				return err
			}
			if json.Unmarshal([]byte(members), &subject.Scopes) != nil || domain.ValidateID(subject.ID) != nil || subject.Revision < 1 || !validSHA256(subject.BindingHash) {
				return erasureNotFound()
			}
			if subject.Kind == "atom" {
				if len(subject.Scopes) != 0 {
					return erasureNotFound()
				}
				subject.Scopes = nil
			} else {
				scopes, err := knowledgeScopes(members)
				if err != nil || !slices.Equal(scopes, subject.Scopes) {
					return erasureNotFound()
				}
			}
			raw, _ := json.Marshal(struct {
				Subject erasureObjectKey `json:"subject"`
				Scopes  []string         `json:"scopes,omitempty"`
			}{subject.erasureObjectKey, subject.Scopes})
			if subject.BindingHash != knowledgeHash(raw) {
				return erasureNotFound()
			}
			p.subjects[subject.erasureObjectKey] = subject
			return nil
		}, r.ReceiptID)
	if err != nil {
		return nil, c, err
	}
	var digest string
	c, digest, err = p.closure()
	if err != nil || digest != r.ClosureFingerprint || len(c.Objects) != r.ObjectCount || len(c.Edges) != r.EdgeCount {
		return nil, c, erasureNotFound()
	}
	// The immutable seal is kept separate: reauthorization may add current
	// contributors, but never rediscovers or changes copies admitted for GC.
	for _, subject := range c.Authorities {
		if err = p.reloadAuthority(ctx, tx, subject); err != nil {
			return nil, c, err
		}
	}
	if err = p.authorize(ctx, principal, selector); err != nil {
		return nil, c, err
	}
	return p, c, nil
}

func (p *erasureSeeds) reloadAuthority(ctx context.Context, tx *sql.Tx, subject erasureAuthority) error {
	switch subject.Kind {
	case "solo_payload":
		metadata, _, err := soloPayloadMetadata(ctx, tx, subject.ID)
		object, found := p.objects[subject.erasureObjectKey]
		if err != nil || subject.Revision != 1 || !found || object.BindingHash != metadata.Digest {
			return erasureNotFound()
		}
		// The sealed contributors are independently reloaded by the caller.
		// Retained payload metadata suffices even after physical content cleanup.
		members, err := json.Marshal([]string{metadata.Project})
		if err != nil {
			return err
		}
		return p.structuredAuthority(subject.Kind, subject.ID, string(members), 1)
	case "procedure":
		var members string
		var head int64
		if err := tx.QueryRowContext(ctx, `SELECT memberships,head_revision FROM procedure_records WHERE candidate_id=?`, subject.ID).Scan(&members, &head); err != nil || head != subject.Revision {
			return erasureNotFound()
		}
		return p.structuredAuthority(subject.Kind, subject.ID, members, head)
	case "working_context":
		var members string
		var head int64
		if err := tx.QueryRowContext(ctx, `SELECT memberships,head_revision FROM working_context_records WHERE context_id=?`, subject.ID).Scan(&members, &head); err != nil || head != subject.Revision {
			return erasureNotFound()
		}
		return p.structuredAuthority(subject.Kind, subject.ID, members, head)
	case "atom", "evidence", "assertion":
		return p.operationalAuthority(ctx, tx, subject.Kind, subject.ID, subject.Revision)
	case "knowledge":
		// Retry the already checked authority manifest, not ordinary content
		// liveness: source GC intentionally replaces the payload with an erasure
		// receipt. Every sealed ancestor/source is independently reloaded below;
		// assertion reloads also require its current head's Evidence authority.
		var members, hash string
		var head int64
		err := tx.QueryRowContext(ctx, `SELECT r.memberships,r.memberships_hash,h.revision
		 FROM knowledge_records r JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id
		 JOIN knowledge_versions v ON v.knowledge_id=r.knowledge_id AND v.revision=?
		 WHERE r.knowledge_id=?`, subject.Revision, subject.ID).Scan(&members, &hash, &head)
		if err != nil || subject.Revision > head || head > domain.MaxKnowledgeRevisions || knowledgeHash([]byte(members)) != hash {
			return erasureNotFound()
		}
		return p.structuredAuthority(subject.Kind, subject.ID, members, subject.Revision)
	case "episode", "selection", "maintenance_job":
		if subject.Revision != 1 {
			return erasureNotFound()
		}
		var members string
		var err error
		switch subject.Kind {
		case "episode":
			err = tx.QueryRowContext(ctx, `SELECT e.memberships FROM episodes e JOIN episode_heads h ON h.episode_id=e.episode_id WHERE e.episode_id=?`, subject.ID).Scan(&members)
		case "selection":
			err = tx.QueryRowContext(ctx, `SELECT memberships FROM knowledge_selections WHERE output_id=?`, subject.ID).Scan(&members)
		case "maintenance_job":
			err = tx.QueryRowContext(ctx, `SELECT scopes FROM maintenance_jobs WHERE job_id=?`, subject.ID).Scan(&members)
			// Queue cleanup may remove this immutable scoped row. Its checked
			// membership binding survives in the seal; grants are still fresh.
			if errors.Is(err, sql.ErrNoRows) {
				if _, found := p.objects[subject.erasureObjectKey]; !found {
					return erasureNotFound()
				}
				raw, encodeErr := json.Marshal(subject.Scopes)
				members, err = string(raw), encodeErr
			}
		}
		if err != nil {
			return erasureNotFound()
		}
		return p.structuredAuthority(subject.Kind, subject.ID, members, subject.Revision)
	default:
		return erasureNotFound()
	}
}
