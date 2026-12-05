package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func soloIntegrityPendingQueueRow(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
	var valid bool
	var err error
	switch table {
	case "intake_outbox":
		valid, err = soloIntegrityPendingOutbox(ctx, conn, row)
	case "embedding_reindex_items":
		valid, err = soloIntegrityPendingReindex(ctx, conn, row)
	case "maintenance_jobs":
		valid, err = soloIntegrityPendingMaintenance(ctx, conn, row)
	case "knowledge_rebuild_plans":
		valid, _, err = soloIntegrityPendingRebuildPlan(ctx, conn, row)
	case "knowledge_rebuild_reference_sets", "knowledge_rebuild_references":
		var principal, command string
		err = conn.QueryRowContext(ctx, `SELECT principal,command_id FROM `+table+` WHERE rowid=?`, row).Scan(&principal, &command)
		if err != nil {
			break
		}
		var parent int64
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM knowledge_rebuild_plans WHERE principal=? AND command_id=?`, principal, command).Scan(&parent)
		if err != nil {
			break
		}
		valid, _, err = soloIntegrityPendingRebuildPlan(ctx, conn, parent)
	default:
		return false, nil
	}
	if err == sql.ErrNoRows {
		return false, nil
	}
	return valid, err
}

func soloIntegrityPendingOutbox(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var valid sql.NullBool
	err := conn.QueryRowContext(ctx, `SELECT o.rowid>0
 AND length(CAST(o.receipt_id AS BLOB))=36 AND o.sequence=i.rowid AND i.rowid>0
 AND o.attempts>=0 AND o.consumer IN('memory_policy','state')
 AND (o.leased_until IS NULL OR o.leased_until>0)
 AND (o.delivered_at IS NULL OR (o.delivered_at>0 AND o.leased_until IS NULL))
 AND (b.receipt_id IS NULL OR (b.source_namespace=i.source_namespace AND b.fingerprint=i.fingerprint AND b.memberships=i.scopes AND b.policy_epoch>0 AND b.configuration_revision>0 AND b.admitted_at>0))
 AND (a.receipt_id IS NULL OR (a.fingerprint=i.fingerprint AND a.policy_epoch>0 AND a.admitted_at>0))
 AND (e.receipt_id IS NULL OR (e.sequence=o.sequence AND e.fingerprint=i.fingerprint AND (a.receipt_id IS NULL OR e.project_scope=a.project_scope)))
 AND (o.consumer!='state' OR i.event_type NOT IN('state.change/1','state.compensation/1') OR o.delivered_at IS NULL OR (e.receipt_id IS NOT NULL AND a.receipt_id IS NOT NULL))
 AND (o.consumer!='memory_policy' OR b.receipt_id IS NULL OR
      ((o.delivered_at IS NULL AND NOT EXISTS(SELECT 1 FROM memory_policy_effects m WHERE m.receipt_id=o.receipt_id)) OR
       EXISTS(SELECT 1 FROM memory_policy_effects m WHERE m.receipt_id=o.receipt_id AND m.applied_at=o.delivered_at)))
 AND NOT EXISTS(SELECT 1 FROM solo_session_admissions s
   WHERE s.origin_kind='intake' AND s.origin_id=o.receipt_id
   AND EXISTS(SELECT 1 FROM solo_session_consumers c WHERE c.admission_id=s.admission_id AND c.consumer=o.consumer)
   AND ((o.delivered_at IS NULL AND EXISTS(SELECT 1 FROM solo_session_consumer_receipts r WHERE r.admission_id=s.admission_id AND r.consumer=o.consumer))
     OR (o.delivered_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM solo_session_consumer_receipts r WHERE r.admission_id=s.admission_id AND r.consumer=o.consumer AND r.completed_at=o.delivered_at))))
 FROM intake_outbox o LEFT JOIN intake_events i ON i.receipt_id=o.receipt_id
 LEFT JOIN memory_ingest_bindings b ON b.receipt_id=o.receipt_id
 LEFT JOIN state_authority a ON a.receipt_id=o.receipt_id
 LEFT JOIN state_effects e ON e.receipt_id=o.receipt_id WHERE o.rowid=?`, row).Scan(&valid)
	return err == nil && valid.Valid && valid.Bool, err
}

// A LEFT JOIN is deliberate: a corrupt item with a missing generation must be
// consumed and reported, rather than disappearing while keeping the scan alive.
func soloIntegrityPendingReindex(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var revision int64
	var completed sql.NullInt64
	var status sql.NullString
	var version, embedding, atom bool
	err := conn.QueryRowContext(ctx, `SELECT i.source_revision,i.completed_at,g.status,
 EXISTS(SELECT 1 FROM events e WHERE e.atom_id=i.atom_id AND e.atom_revision=i.source_revision),
 EXISTS(SELECT 1 FROM atom_embeddings b WHERE b.generation_id=i.generation_id AND b.atom_id=i.atom_id AND b.created_at>0),
 EXISTS(SELECT 1 FROM atoms a WHERE a.id=i.atom_id AND a.authorization_model='legacy')
 FROM embedding_reindex_items i LEFT JOIN embedding_generations g ON g.id=i.generation_id
 WHERE i.rowid=?`, row).Scan(&revision, &completed, &status, &version, &embedding, &atom)
	if err != nil {
		return false, err
	}
	valid := row > 0 && revision > 0 && version && atom && status.Valid &&
		slices.Contains([]string{"active", "building", "retired"}, status.String)
	if completed.Valid {
		valid = valid && completed.Int64 > 0 && embedding
	}
	if status.String != "building" {
		valid = valid && completed.Valid
	}
	return valid, nil
}

func soloIntegrityPendingRebuildPlan(ctx context.Context, conn *sql.Conn, row int64) (valid, redacted bool, err error) {
	var bounded bool
	err = conn.QueryRowContext(ctx, `SELECT rowid>0 AND length(CAST(principal AS BLOB)) BETWEEN 1 AND 256 AND length(CAST(command_id AS BLOB))=36 AND length(CAST(selector AS BLOB))<=2048 AND length(CAST(plan AS BLOB))<=32768 AND length(CAST(target_id AS BLOB))=36 AND length(CAST(job_id AS BLOB))=36 AND length(CAST(fingerprint AS BLOB))=64 AND length(CAST(plan_digest AS BLOB))=64 FROM knowledge_rebuild_plans WHERE rowid=?`, row).Scan(&bounded)
	if err != nil || !bounded {
		return false, false, err
	}
	var p rebuildPlan
	err = conn.QueryRowContext(ctx, `SELECT principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest,proposal_revision,proposal_recorded FROM knowledge_rebuild_plans WHERE rowid=?`, row).Scan(&p.Principal, &p.Command, &p.Fingerprint, &p.Selector, &p.Target, &p.Revision, &p.Plan, &p.Job, &p.Digest, &p.Proposal, &p.Recorded)
	if err != nil {
		return false, false, err
	}
	valid = scopepolicy.Text(p.Principal) && domain.ValidateID(p.Command) == nil && domain.ValidateID(p.Target) == nil && domain.ValidateID(p.Job) == nil && validSHA256(p.Fingerprint) && validSHA256(p.Digest) && p.Revision >= 1 && p.Revision <= domain.MaxKnowledgeRevisions && p.Proposal.Valid == p.Recorded.Valid
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_retained_redactions WHERE copy_kind='knowledge_rebuild_plan' AND address_a=? AND address_b=?)`, p.Principal, p.Command).Scan(&redacted); err != nil {
		return false, redacted, err
	}
	var plan domain.KnowledgeRebuild
	if redacted {
		// The dedicated retained-receipt pass must prove replacement markers;
		// hashing receipt bytes as if they were the original plan is invalid.

	} else {
		valid = valid && p.Digest == rebuildDigest(p) && len(p.Plan) <= 32768 && len(p.Selector) <= 2048 && json.Valid([]byte(p.Selector))
		if json.Unmarshal([]byte(p.Plan), &plan) != nil {
			valid = false
		} else {
			original := plan
			plan.Input = json.RawMessage(`{}`)
			normalized, e := domain.NormalizeKnowledgeRebuild(plan)
			normalized.Input = nil
			canonical, _ := json.Marshal(normalized)
			valid = valid && e == nil && string(original.Input) == "null" && string(canonical) == p.Plan && original.CommandID == p.Command && original.Proposal.KnowledgeID == p.Target && original.Proposal.ExpectedRevision == p.Revision
			plan = original
		}
	}
	refsOK, e := soloIntegrityRebuildReferences(ctx, conn, p, redacted)
	if e != nil {
		return false, redacted, e
	}
	valid = valid && refsOK
	if redacted && valid {
		valid, err = soloIntegrityPendingRebuildRedaction(ctx, conn, p)
		if err != nil {
			return false, redacted, err
		}
	}
	if p.Proposal.Valid {
		valid = valid && p.Proposal.Int64 == int64(p.Revision)+1 && p.Recorded.Int64 > 0
		if !redacted {
			var bound bool
			if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_commands WHERE principal=? AND command_id=? AND operation='derive' AND knowledge_id=? AND revision=? AND recorded_at=?)`, p.Principal, plan.Proposal.CommandID, p.Target, p.Proposal.Int64, p.Recorded.Int64).Scan(&bound); err != nil {
				return false, redacted, err
			}
			valid = valid && bound
		}
	}
	return valid, redacted, nil
}

// Erasure retains the exact rebuildCopy metadata binding while destroying its
// selector and plan. The closure pass separately proves the full receipt; this
// queue proof checks the physical replacement and its immutable object identity.
func soloIntegrityPendingRebuildRedaction(ctx context.Context, conn *sql.Conn, p rebuildPlan) (bool, error) {
	var manifest string
	if err := conn.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_sets WHERE principal=? AND command_id=?`, p.Principal, p.Command).Scan(&manifest); err != nil {
		return false, err
	}
	key := erasureObjectKey{"knowledge_rebuild_plan", erasureRebuildID(p.Principal, p.Command), 1}
	binding := erasureRebuildBinding{Principal: p.Principal, Command: p.Command, Fingerprint: p.Fingerprint, Target: p.Target, Job: p.Job, Digest: p.Digest, SourceRefs: manifest, Revision: int64(p.Revision), Proposal: p.Proposal, Recorded: p.Recorded}
	raw, err := json.Marshal(struct {
		Object  erasureObjectKey `json:"object"`
		Binding any              `json:"binding"`
	}{key, binding})
	if err != nil {
		return false, err
	}
	var valid bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM erasure_retained_redactions d
 JOIN erasure_objects o ON o.receipt_id=d.receipt_id AND o.object_kind=d.object_kind AND o.object_id=d.object_id AND o.object_revision=d.object_revision
 JOIN erasure_receipts r ON r.receipt_id=d.receipt_id
 JOIN core_metadata core ON core.singleton=1 AND core.core_id=r.core_id
 WHERE d.copy_kind='knowledge_rebuild_plan' AND d.copy_id=? AND d.copy_revision=1
 AND d.object_kind=d.copy_kind AND d.object_id=d.copy_id AND d.object_revision=1
 AND d.address_a=? AND d.address_b=? AND d.address_c='' AND d.address_d=''
 AND o.binding_hash=? AND r.version=1 AND r.policy_id='explicit-erasure-v1' AND r.policy_version=1
 AND r.sequence>0 AND r.policy_epoch>0 AND r.recorded_at>0 AND d.redacted_at>=r.recorded_at
 AND length(r.receipt_id)=36 AND length(r.command_id)=36 AND length(core.core_id)=36
 AND length(CAST(r.principal AS BLOB)) BETWEEN 1 AND 256
 AND length(r.command_fingerprint)=64 AND r.command_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND length(r.closure_fingerprint)=64 AND r.closure_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND r.target_count BETWEEN 1 AND 32 AND r.object_count BETWEEN 1 AND 4096 AND r.edge_count BETWEEN 0 AND 16384
 AND d.payload_bytes BETWEEN 4 AND 34816
 AND d.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',r.receipt_id)
 AND ?=d.marker AND ?=d.marker)`, key.ID, p.Principal, p.Command, knowledgeHash(raw), p.Selector, p.Plan).Scan(&valid)
	return valid, err
}
