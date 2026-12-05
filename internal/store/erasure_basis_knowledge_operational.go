package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisKnowledgeOperational = errors.New("invalid native Knowledge operational basis")

// Only the fixed native projections below can supply metadata. Capture is inert:
// it neither enrolls writers nor proves historical Resolve or original issuance.
// Command participants (16), dependency slots (16), and rebuild references (33)
// are producer bounds, not new limits on retained history or total store rows.
var erasureBasisKnowledgeOperationalDescriptors = map[string]erasureBasisStructuredDescriptor{
	"knowledge_current_dependencies": {
		where:      "n.knowledge_id=? AND n.assertion_id=?",
		projection: `json_object('knowledge_id',n.knowledge_id,'assertion_id',n.assertion_id,'revision',n.revision,'assertion_version',n.assertion_version,'role',n.role,'evidence_id',n.evidence_id)`,
		valid:      `n.revision BETWEEN 1 AND 1024 AND n.assertion_version BETWEEN 1 AND 1024 AND n.role IN ('substantive','reference_only','unknown') AND EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_sources s ON s.knowledge_id=h.knowledge_id AND s.revision=h.revision WHERE h.knowledge_id=n.knowledge_id AND h.revision=n.revision AND s.assertion_id=n.assertion_id AND s.assertion_version=n.assertion_version AND s.role=n.role AND s.evidence_id=n.evidence_id)`,
		relations:  `SELECT 'source','knowledge_sources',revision,json_array(knowledge_id,revision,assertion_id) FROM selected UNION ALL SELECT 'barrier','knowledge_dependency_barriers',0,json_array(assertion_id) FROM selected`, limit: 2,
	},
	"knowledge_dependency_barriers": {
		where: "n.assertion_id=?", projection: `json_object('assertion_id',n.assertion_id,'source_version',n.source_version,'dependents',n.dependents,'cursor',n.cursor,'pending',n.pending,'recorded_at',n.recorded_at)`,
		valid:     `n.source_version BETWEEN 1 AND 1024 AND n.dependents BETWEEN 1 AND 10000 AND n.pending IN (0,1) AND (n.cursor='' OR length(n.cursor)=36) AND EXISTS(SELECT 1 FROM assertions a WHERE a.assertion_id=n.assertion_id AND a.current_version=n.source_version) AND n.dependents=(SELECT count(*) FROM (SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=n.assertion_id UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=n.assertion_id))`,
		relations: `SELECT 'source','assertion_versions',source_version,json_array(assertion_id,source_version) FROM selected`, limit: 1,
	},
	"knowledge_invalidation_projection": {
		where: "n.knowledge_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'stale',n.stale)`,
		valid:     `n.revision BETWEEN 1 AND 1024 AND n.stale IN (0,1) AND EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=n.knowledge_id AND h.revision=n.revision) AND (n.stale=0 OR EXISTS(SELECT 1 FROM knowledge_current_dependencies d JOIN assertions a ON a.assertion_id=d.assertion_id WHERE d.knowledge_id=n.knowledge_id AND d.assertion_version<>a.current_version))`,
		relations: `SELECT 'version','knowledge_versions',revision,json_array(knowledge_id,revision) FROM selected`, limit: 1,
	},
	"knowledge_lineage_barriers": {
		where: "n.knowledge_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'recorded_at',n.recorded_at)`,
		valid:     `n.revision BETWEEN 1 AND 1024 AND EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=n.knowledge_id AND h.revision=n.revision AND h.recorded_at=n.recorded_at)`,
		relations: `SELECT 'version','knowledge_versions',revision,json_array(knowledge_id,revision) FROM selected`, limit: 1,
	},
	"knowledge_lineage_frontier": {
		where: "n.origin_id=? AND n.origin_revision=? AND n.node_id=?", projection: `json_object('origin_id',n.origin_id,'origin_revision',n.origin_revision,'node_id',n.node_id,'cursor',n.cursor,'done',n.done)`,
		valid:     `n.origin_revision BETWEEN 1 AND 1024 AND n.done IN(0,1) AND (n.cursor='' OR length(n.cursor)=36) AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.origin_id AND v.revision=n.origin_revision) AND EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=n.node_id)`,
		relations: `SELECT 'origin','knowledge_versions',origin_revision,json_array(origin_id,origin_revision) FROM selected UNION ALL SELECT 'node','knowledge_records',0,json_array(node_id) FROM selected`, limit: 2,
	},
	"knowledge_invalidation_commands": {
		where: "n.principal=? AND n.command_id=?", projection: `json_object('principal',n.principal,'command_id',n.command_id,'assertion_id',n.assertion_id,'source_version',n.source_version,'fingerprint',n.fingerprint,'first_cursor',n.first_cursor,'last_cursor',n.last_cursor,'finished',n.finished,'participant_count',n.participant_count,'participants_hash',n.participants_hash,'recorded_at',n.recorded_at)`,
		valid:     `n.source_version BETWEEN 1 AND 1024 AND n.finished IN(0,1) AND n.participant_count BETWEEN 0 AND 16 AND (n.first_cursor='' OR length(n.first_cursor)=36) AND (n.last_cursor='' OR length(n.last_cursor)=36) AND n.last_cursor>=n.first_cursor AND (n.participant_count=0 AND n.first_cursor=n.last_cursor AND n.finished=1 OR n.participant_count>0 AND n.last_cursor>n.first_cursor) AND EXISTS(SELECT 1 FROM assertion_versions a WHERE a.assertion_id=n.assertion_id AND a.version=n.source_version)`,
		relations: `SELECT 'source','assertion_versions',source_version,json_array(assertion_id,source_version) FROM selected UNION ALL SELECT 'participant','knowledge_invalidation_participants',0,json_array(p.principal,p.command_id,p.knowledge_id) FROM selected n JOIN knowledge_invalidation_participants p USING(principal,command_id)`, limit: 17,
	},
	"knowledge_lineage_sweep_commands": {
		where: "n.principal=? AND n.command_id=?", projection: `json_object('principal',n.principal,'command_id',n.command_id,'origin_id',n.origin_id,'origin_revision',n.origin_revision,'fingerprint',n.fingerprint,'participant_count',n.participant_count,'participants_hash',n.participants_hash,'recorded_at',n.recorded_at)`,
		valid:     `n.origin_revision BETWEEN 1 AND 1024 AND n.participant_count BETWEEN 0 AND 16 AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.origin_id AND v.revision=n.origin_revision)`,
		relations: `SELECT 'origin','knowledge_versions',origin_revision,json_array(origin_id,origin_revision) FROM selected UNION ALL SELECT 'participant','knowledge_lineage_sweep_participants',0,json_array(p.principal,p.command_id,p.knowledge_id) FROM selected n JOIN knowledge_lineage_sweep_participants p USING(principal,command_id)`, limit: 17,
	},
}

func init() {
	// Same immutable participant grammar, two separate closed native producers.
	for _, pair := range [][2]string{{"knowledge_invalidation_participants", "knowledge_invalidation_commands"}, {"knowledge_lineage_sweep_participants", "knowledge_lineage_sweep_commands"}} {
		erasureBasisKnowledgeOperationalDescriptors[pair[0]] = erasureBasisStructuredDescriptor{
			where:      "n.principal=? AND n.command_id=? AND n.knowledge_id=?",
			projection: `json_object('principal',n.principal,'command_id',n.command_id,'knowledge_id',n.knowledge_id,'revision',n.revision,'stale',n.stale)`,
			valid:      `n.revision BETWEEN 1 AND 1024 AND n.stale IN(0,1) AND EXISTS(SELECT 1 FROM ` + pair[1] + ` c JOIN knowledge_versions v ON v.knowledge_id=n.knowledge_id AND v.revision=n.revision WHERE c.principal=n.principal AND c.command_id=n.command_id AND v.recorded_at<=c.recorded_at)`,
			relations:  `SELECT 'command','` + pair[1] + `',0,json_array(principal,command_id) FROM selected UNION ALL SELECT 'version','knowledge_versions',revision,json_array(knowledge_id,revision) FROM selected`, limit: 2,
		}
	}
}

func captureErasureBasisKnowledgeOperationalUsing(ctx context.Context, tx erasureBasisReader, family, key string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if tx == nil {
		return zero, errErasureBasisKnowledgeOperational
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, key)
	if err != nil {
		return zero, err
	}
	if strings.HasPrefix(family, "knowledge_rebuild_") {
		return erasureBasisKnowledgeRebuild(ctx, tx, family, key, parts)
	}
	d, ok := erasureBasisKnowledgeOperationalDescriptors[family]
	if !ok {
		return zero, errErasureBasisKnowledgeOperational
	}
	var count, size, valid int64
	err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(`+d.projection+` AS BLOB))),0),coalesce(min(CASE WHEN `+d.valid+` THEN 1 ELSE 0 END),0) FROM `+family+` n WHERE `+d.where, parts...).Scan(&count, &size, &valid)
	if err != nil {
		return zero, err
	}
	if count != 1 || size < 2 || size > 4096 || valid != 1 {
		return zero, errErasureBasisKnowledgeOperational
	}
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT `+d.projection+` FROM `+family+` n WHERE `+d.where, parts...).Scan(&raw); err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: key, Metadata: []byte(raw), MetadataHash: knowledgeHash([]byte(raw)), Relations: []erasureBasisSourceRelation{}}
	if err = erasureBasisStructuredMetadata(f.Metadata); err != nil {
		return zero, err
	}
	var cursors struct {
		Cursor string `json:"cursor"`
		First  string `json:"first_cursor"`
		Last   string `json:"last_cursor"`
	}
	if json.Unmarshal(f.Metadata, &cursors) != nil {
		return zero, errErasureBasisKnowledgeOperational
	}
	for _, cursor := range []string{cursors.Cursor, cursors.First, cursors.Last} {
		if cursor != "" && domain.ValidateID(cursor) != nil {
			return zero, errErasureBasisKnowledgeOperational
		}
	}
	// Operational rows have no native revision column in their PK; their revision
	// fields describe the exact version edges, not a fabricated row revision.
	if err = erasureBasisKnowledgeOperationalRelations(ctx, tx, d, parts, &f); err != nil {
		return zero, err
	}
	if family == "knowledge_invalidation_commands" || family == "knowledge_lineage_sweep_commands" || strings.HasSuffix(family, "_participants") {
		commandFamily := family
		if strings.HasSuffix(family, "_participants") {
			commandFamily = strings.TrimSuffix(family, "_participants") + "_commands"
		}
		if err = erasureBasisKnowledgeParticipants(ctx, tx, commandFamily, parts[0].(string), parts[1].(string)); err != nil {
			return zero, err
		}
	}
	if family == "knowledge_current_dependencies" || family == "knowledge_invalidation_projection" {
		m := knowledgeMetadata{id: parts[0].(string)}
		if err = tx.QueryRowContext(ctx, `SELECT h.revision,r.source_count FROM knowledge_heads h JOIN knowledge_records r USING(knowledge_id) WHERE h.knowledge_id=?`, m.id).Scan(&m.head, &m.sourceCount); err != nil {
			return zero, err
		}
		if m.sourceCount < 1 || m.sourceCount > 16 {
			return zero, errErasureBasisKnowledgeOperational
		}
		var children, maxID, missing int64
		if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(d.assertion_id AS BLOB))),0),coalesce(sum(CASE WHEN NOT EXISTS(SELECT 1 FROM assertions a WHERE a.assertion_id=d.assertion_id) THEN 1 ELSE 0 END),0) FROM knowledge_current_dependencies d WHERE d.knowledge_id=?`, m.id).Scan(&children, &maxID, &missing); err != nil {
			return zero, err
		}
		if children != int64(m.sourceCount) || maxID != 36 || missing != 0 {
			return zero, errErasureBasisKnowledgeOperational
		}
		rows, e := tx.QueryContext(ctx, `SELECT d.assertion_id,a.current_version FROM knowledge_current_dependencies d JOIN assertions a ON a.assertion_id=d.assertion_id WHERE d.knowledge_id=? ORDER BY d.assertion_id LIMIT 17`, m.id)
		if e != nil {
			return zero, e
		}
		for rows.Next() {
			var source knowledgeSource
			if e = rows.Scan(&source.ref.AssertionID, &source.current); e != nil {
				break
			}
			if domain.ValidateID(source.ref.AssertionID) != nil {
				e = errErasureBasisKnowledgeOperational
				break
			}
			m.sources = append(m.sources, source)
		}
		if e == nil {
			e = rows.Err()
		}
		rows.Close()
		if e != nil {
			return zero, e
		}
		if len(m.sources) != m.sourceCount {
			return zero, errErasureBasisKnowledgeOperational
		}
		for _, source := range m.sources {
			if e = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(cursor AS BLOB))),0) FROM knowledge_dependency_barriers WHERE assertion_id=?`, 36, source.ref.AssertionID); e != nil {
				return zero, e
			}
			if _, e = erasureBasisReaderLoadInvalidationBarrier(ctx, tx, source.ref.AssertionID, true); e != nil {
				return zero, e
			}
		}
		if err = erasureBasisReaderKnowledgeInvalidationProof(ctx, tx, m); err != nil {
			return zero, err
		}
	}
	return f, nil
}

// Rebuild plans retain their original reference set after their private selector
// and computation plan are scrubbed. A seal authenticates the native marker, not
// a recovered original plan or original admission decision.
type erasureBasisKnowledgeRebuildMetadata struct {
	Principal                  string             `json:"principal"`
	Command                    string             `json:"command_id"`
	Fingerprint                string             `json:"command_fingerprint"`
	Target                     string             `json:"target_id"`
	Revision                   int                `json:"target_revision"`
	Job                        string             `json:"job_id"`
	Digest                     string             `json:"plan_digest"`
	Proposal                   sql.NullInt64      `json:"proposal_revision"`
	Recorded                   sql.NullInt64      `json:"proposal_recorded"`
	References                 []rebuildReference `json:"references"`
	OriginalAvailable          bool               `json:"original_plan_available"`
	SelectorHash               string             `json:"selector_sha256,omitempty"`
	PlanHash                   string             `json:"plan_sha256,omitempty"`
	OriginalAdmissionAvailable bool               `json:"original_admission_authority_available"`
}

func erasureBasisKnowledgeRebuildSeal(ctx context.Context, tx erasureBasisReader, p, c string) (bool, error) {
	id := erasureRebuildID(p, c)
	var count, size int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(marker AS BLOB)),length(CAST(claim_marker AS BLOB)),length(CAST(address_a AS BLOB)),length(CAST(address_b AS BLOB)),length(CAST(address_c AS BLOB)),length(CAST(address_d AS BLOB)))),0) FROM erasure_retained_redactions WHERE copy_kind='knowledge_rebuild_plan' AND copy_id=? AND copy_revision=1`, id).Scan(&count, &size); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	if count != 1 || size > 256 {
		return false, errErasureBasisKnowledgeOperational
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_retained_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN knowledge_rebuild_plans p ON p.principal=m.address_a AND p.command_id=m.address_b WHERE m.copy_kind='knowledge_rebuild_plan' AND m.copy_id=? AND m.copy_revision=1 AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=1 AND m.address_a=? AND m.address_b=? AND m.address_c='' AND m.address_d='' AND m.payload_bytes BETWEEN 0 AND 34816 AND r.recorded_at>0 AND m.redacted_at>=r.recorded_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND m.claim_marker='quipu.erasure-redaction:'||m.receipt_id AND p.selector=m.marker AND p.plan=m.marker AND EXISTS(SELECT 1 FROM erasure_retained_copies c WHERE c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision AND c.address_a=m.address_a AND c.address_b=m.address_b AND c.address_c=m.address_c AND c.address_d=m.address_d))`, id, p, c).Scan(&valid)
	if err != nil {
		return false, err
	}
	if !valid {
		return false, errErasureBasisKnowledgeOperational
	}
	return true, nil
}

func erasureBasisKnowledgeRebuild(ctx context.Context, tx erasureBasisReader, family, key string, parts []any) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	p, c := parts[0].(string), parts[1].(string)
	// All fields and child rows are bounded before loading plan/selector/manifest.
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(CASE WHEN length(CAST(principal AS BLOB))>256 OR length(command_id)<>36 OR length(fingerprint)<>64 OR length(target_id)<>36 OR length(job_id)<>36 OR length(plan_digest)<>64 OR length(CAST(selector AS BLOB))>2048 OR length(CAST(plan AS BLOB))>32768 THEN 1 ELSE 0 END),0) FROM knowledge_rebuild_plans WHERE principal=? AND command_id=?`, 0, p, c); err != nil {
		return zero, err
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_refs AS BLOB))),0) FROM knowledge_rebuild_reference_sets WHERE principal=? AND command_id=?`, 8192, p, c); err != nil {
		return zero, err
	}
	var count, valid int
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(CASE WHEN source_kind IN('assertion','knowledge') AND length(source_id)=36 AND source_revision BETWEEN 1 AND 1024 THEN 1 ELSE 0 END),0) FROM knowledge_rebuild_references WHERE principal=? AND command_id=?`, p, c).Scan(&count, &valid); err != nil {
		return zero, err
	}
	if count < 2 || count > 33 || valid != 1 {
		return zero, errErasureBasisKnowledgeOperational
	}
	var r rebuildPlan
	if err := tx.QueryRowContext(ctx, `SELECT principal,command_id,fingerprint,selector,target_id,target_revision,plan,job_id,plan_digest,proposal_revision,proposal_recorded FROM knowledge_rebuild_plans WHERE principal=? AND command_id=?`, p, c).Scan(&r.Principal, &r.Command, &r.Fingerprint, &r.Selector, &r.Target, &r.Revision, &r.Plan, &r.Job, &r.Digest, &r.Proposal, &r.Recorded); err != nil {
		return zero, err
	}
	if !scopepolicy.Text(p) || domain.ValidateID(c) != nil || domain.ValidateID(r.Target) != nil || domain.ValidateID(r.Job) != nil || !cutoverHashValid(r.Fingerprint) || !cutoverHashValid(r.Digest) || r.Revision < 1 || r.Revision > 1024 || r.Proposal.Valid != r.Recorded.Valid || r.Proposal.Valid && (r.Proposal.Int64 != int64(r.Revision+1) || !selectionEventTime(r.Recorded.Int64)) {
		return zero, errErasureBasisKnowledgeOperational
	}
	manifest, refs, err := erasureBasisReaderRebuildReferences(ctx, tx, p, c)
	if err != nil {
		return zero, err
	}
	if len(refs) != count || !slices.Contains(refs, rebuildReference{"knowledge", r.Target, int64(r.Revision)}) {
		return zero, errErasureBasisKnowledgeOperational
	}
	scrubbed, err := erasureBasisKnowledgeRebuildSeal(ctx, tx, p, c)
	if err != nil {
		return zero, err
	}
	var request domain.KnowledgeRebuild
	if !scrubbed {
		if r.Digest != rebuildDigest(r) || json.Unmarshal([]byte(r.Plan), &request) != nil || request.Version != 1 || request.CommandID != c || request.Proposal.KnowledgeID != r.Target || request.Proposal.ExpectedRevision != r.Revision || len(request.Input) != 0 && string(request.Input) != "null" {
			return zero, errErasureBasisKnowledgeOperational
		}
		var selector *scopepolicy.Selector
		if json.Unmarshal([]byte(r.Selector), &selector) != nil {
			return zero, errErasureBasisKnowledgeOperational
		}
		canonical, _ := json.Marshal(selector)
		if string(canonical) != r.Selector {
			return zero, errErasureBasisKnowledgeOperational
		}
		request.Input = json.RawMessage(`null`)
		normalized, e := domain.NormalizeKnowledgeRebuild(request)
		normalized.Input = nil
		canonical, _ = json.Marshal(normalized)
		if e != nil || string(canonical) != r.Plan {
			return zero, errErasureBasisKnowledgeOperational
		}
		if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_refs AS BLOB))),0) FROM knowledge_rebuild_reference_values WHERE principal=? AND command_id=?`, 8192, p, c); e != nil {
			return zero, e
		}
		var actual string
		if err = tx.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_values WHERE principal=? AND command_id=?`, p, c).Scan(&actual); err != nil {
			return zero, err
		}
		if actual != manifest {
			return zero, errErasureBasisKnowledgeOperational
		}
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: key, Relations: []erasureBasisSourceRelation{}}
	add := func(predicate, family string, revision int64, key ...any) error {
		return erasureBasisSelectionAdd(ctx, &f, predicate, family, revision, key...)
	}
	// These sources remain historical even if their native heads advance.
	for _, ref := range refs {
		target := "knowledge_versions"
		if ref.Kind == "assertion" {
			target = "assertion_versions"
		}
		var exists bool
		column := "knowledge_id"
		revision := "revision"
		if ref.Kind == "assertion" {
			column = "assertion_id"
			revision = "version"
		}
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+target+` WHERE `+column+`=? AND `+revision+`=?)`, ref.ID, ref.Revision).Scan(&exists); err != nil {
			return zero, err
		}
		if !exists {
			return zero, errErasureBasisKnowledgeOperational
		}
	}
	switch family {
	case "knowledge_rebuild_plans":
		m := erasureBasisKnowledgeRebuildMetadata{Principal: p, Command: c, Fingerprint: r.Fingerprint, Target: r.Target, Revision: r.Revision, Job: r.Job, Digest: r.Digest, Proposal: r.Proposal, Recorded: r.Recorded, References: refs, OriginalAvailable: !scrubbed}
		if !scrubbed {
			m.SelectorHash = knowledgeHash([]byte(r.Selector))
			m.PlanHash = knowledgeHash([]byte(r.Plan))
		}
		f.Metadata, err = json.Marshal(m)
		if err != nil {
			return zero, err
		}
		if err = add("references", "knowledge_rebuild_reference_sets", 0, p, c); err != nil {
			return zero, err
		}
		if err = add("target", "knowledge_versions", int64(r.Revision), r.Target, int64(r.Revision)); err != nil {
			return zero, err
		}
		if r.Proposal.Valid {
			var valid bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=? AND revision=? AND operation='derive' AND principal=? AND recorded_at=? AND (? OR command_id=?))`, r.Target, r.Proposal.Int64, p, r.Recorded.Int64, scrubbed, request.Proposal.CommandID).Scan(&valid); err != nil {
				return zero, err
			}
			if !valid {
				return zero, errErasureBasisKnowledgeOperational
			}
			if err = add("proposal", "knowledge_versions", r.Proposal.Int64, r.Target, r.Proposal.Int64); err != nil {
				return zero, err
			}
		}
		var jobs, good int
		if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(CASE WHEN principal=? AND idempotency_key=? THEN 1 ELSE 0 END),1) FROM maintenance_jobs WHERE job_id=?`, p, "knowledge-rebuild:"+c, r.Job).Scan(&jobs, &good); err != nil {
			return zero, err
		}
		if jobs > 1 || good != 1 {
			return zero, errErasureBasisKnowledgeOperational
		}
		if jobs == 1 {
			if err = add("job", "maintenance_jobs", 0, r.Job); err != nil {
				return zero, err
			}
		}
		if scrubbed {
			if err = add("redaction", "erasure_retained_redactions", 0, "knowledge_rebuild_plan", erasureRebuildID(p, c), int64(1)); err != nil {
				return zero, err
			}
		}
	case "knowledge_rebuild_reference_sets":
		f.Metadata, err = json.Marshal(struct {
			Principal  string             `json:"principal"`
			Command    string             `json:"command_id"`
			References []rebuildReference `json:"references"`
		}{p, c, refs})
		if err != nil {
			return zero, err
		}
		if err = add("plan", "knowledge_rebuild_plans", 0, p, c); err != nil {
			return zero, err
		}
		for _, ref := range refs {
			if err = add("reference", "knowledge_rebuild_references", 0, p, c, ref.Kind, ref.ID, ref.Revision); err != nil {
				return zero, err
			}
		}
	case "knowledge_rebuild_references":
		selected := rebuildReference{parts[2].(string), parts[3].(string), parts[4].(int64)}
		if !slices.Contains(refs, selected) {
			return zero, errErasureBasisKnowledgeOperational
		}
		f.Metadata, err = json.Marshal(struct {
			Principal string           `json:"principal"`
			Command   string           `json:"command_id"`
			Reference rebuildReference `json:"reference"`
		}{p, c, selected})
		if err != nil {
			return zero, err
		}
		if err = add("set", "knowledge_rebuild_reference_sets", 0, p, c); err != nil {
			return zero, err
		}
		target := "knowledge_versions"
		if selected.Kind == "assertion" {
			target = "assertion_versions"
		}
		if err = add("source", target, selected.Revision, selected.ID, selected.Revision); err != nil {
			return zero, err
		}
	default:
		return zero, errErasureBasisKnowledgeOperational
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisKnowledgeParticipants(ctx context.Context, tx erasureBasisReader, family, p, c string) error {
	d := erasureBasisKnowledgeOperationalDescriptors[family]
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(`+d.projection+` AS BLOB))),0) FROM `+family+` n WHERE principal=? AND command_id=?`, 4096, p, c); err != nil {
		return err
	}
	var parentValid bool
	if err := tx.QueryRowContext(ctx, `SELECT (`+d.valid+`) FROM `+family+` n WHERE n.principal=? AND n.command_id=?`, p, c).Scan(&parentValid); err != nil {
		return err
	}
	if !parentValid {
		return errErasureBasisKnowledgeOperational
	}
	var parentRaw string
	if err := tx.QueryRowContext(ctx, `SELECT `+d.projection+` FROM `+family+` n WHERE n.principal=? AND n.command_id=?`, p, c).Scan(&parentRaw); err != nil {
		return err
	}
	if err := erasureBasisStructuredMetadata([]byte(parentRaw)); err != nil {
		return err
	}
	table := strings.TrimSuffix(family, "_commands") + "_participants"
	var count int
	var digest, last, first string
	q := `SELECT participant_count,participants_hash,'','' FROM ` + family + ` WHERE principal=? AND command_id=?`
	if family == "knowledge_invalidation_commands" {
		q = `SELECT participant_count,participants_hash,last_cursor,first_cursor FROM ` + family + ` WHERE principal=? AND command_id=?`
	}
	if err := tx.QueryRowContext(ctx, q, p, c).Scan(&count, &digest, &last, &first); err != nil {
		return err
	}
	var actual, size, valid int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(knowledge_id AS BLOB))),0),coalesce(min(CASE WHEN revision BETWEEN 1 AND 1024 AND stale IN(0,1) AND EXISTS(SELECT 1 FROM knowledge_versions v JOIN `+family+` c ON c.principal=n.principal AND c.command_id=n.command_id WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision AND v.recorded_at<=c.recorded_at) THEN 1 ELSE 0 END),1) FROM `+table+` n WHERE principal=? AND command_id=?`, p, c).Scan(&actual, &size, &valid); err != nil {
		return err
	}
	if count < 0 || count > 16 || actual != int64(count) || size > 36 || valid != 1 || !cutoverHashValid(digest) {
		return errErasureBasisKnowledgeOperational
	}
	rows, err := tx.QueryContext(ctx, `SELECT knowledge_id,revision,stale FROM `+table+` WHERE principal=? AND command_id=? ORDER BY knowledge_id LIMIT 17`, p, c)
	if err != nil {
		return err
	}
	participants := []domain.KnowledgeInvalidationParticipant{}
	for rows.Next() {
		var v domain.KnowledgeInvalidationParticipant
		if err = rows.Scan(&v.KnowledgeID, &v.Revision, &v.Stale); err != nil {
			break
		}
		if domain.ValidateID(v.KnowledgeID) != nil {
			err = errErasureBasisKnowledgeOperational
			break
		}
		if family == "knowledge_invalidation_commands" && (v.KnowledgeID <= first || v.KnowledgeID > last) {
			err = errErasureBasisKnowledgeOperational
			break
		}
		participants = append(participants, v)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	if len(participants) != count || invalidationBatchHash(participants) != digest || family == "knowledge_invalidation_commands" && count > 0 && participants[count-1].KnowledgeID != last {
		return errErasureBasisKnowledgeOperational
	}
	return nil
}

func erasureBasisKnowledgeOperationalRelations(ctx context.Context, tx erasureBasisReader, d erasureBasisStructuredDescriptor, parts []any, f *erasureBasisSourceFact) error {
	prefix := `WITH selected AS (SELECT * FROM ` + f.Family + ` n WHERE ` + d.where + `), relations(predicate,family,revision,native_key) AS (` + d.relations + `) `
	var count, size int64
	if err := tx.QueryRowContext(ctx, prefix+`SELECT count(*),coalesce(max(length(CAST(native_key AS BLOB))),0) FROM (SELECT native_key FROM relations LIMIT `+strconv.Itoa(d.limit+1)+`)`, parts...).Scan(&count, &size); err != nil {
		return err
	}
	if count > int64(d.limit) || size > erasureBasisNativeKeyBytes {
		return errErasureBasisKnowledgeOperational
	}
	rows, err := tx.QueryContext(ctx, prefix+`SELECT predicate,family,revision,native_key FROM relations ORDER BY family,native_key,predicate LIMIT `+strconv.Itoa(d.limit+1), parts...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var predicate, family, key string
		var revision int64
		if err = rows.Scan(&predicate, &family, &revision, &key); err != nil {
			return err
		}
		tuple, e := decodeErasureBasisNativeKey(ctx, family, key)
		if e != nil {
			return e
		}
		if revision < 0 || revision > 1024 || len(f.Relations) >= d.limit {
			return errErasureBasisKnowledgeOperational
		}
		for i, part := range tuple {
			if value, ok := part.(string); ok {
				principal := i == 0 && (family == "knowledge_invalidation_commands" || family == "knowledge_lineage_sweep_commands" || family == "knowledge_invalidation_participants" || family == "knowledge_lineage_sweep_participants")
				if principal {
					if len(value) < 1 || len(value) > 256 || !scopepolicy.Text(value) {
						return errErasureBasisKnowledgeOperational
					}
				} else if domain.ValidateID(value) != nil {
					return errErasureBasisKnowledgeOperational
				}
			}
		}
		f.Relations = append(f.Relations, erasureBasisSourceRelation{Predicate: predicate, TargetFamily: family, TargetNativeKey: key, TargetRevision: revision})
	}
	return rows.Err()
}

func captureErasureBasisKnowledgeOperational(ctx context.Context, tx *sql.Tx, family, key string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisKnowledgeOperationalUsing(ctx, reader, family, key)
}
