package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/ajadi/quipu3/internal/consolidation"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisRemaining = errors.New("invalid native remaining basis")

// Closed schema-64 inventory. Historical authorization is deliberately unavailable:
// native journals retain identities, not the original admission decision.
func captureErasureBasisRemainingUsing(ctx context.Context, tx erasureBasisReader, family, key string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil {
		return zero, errErasureBasisRemaining
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, key)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: key, Relations: []erasureBasisSourceRelation{}}
	var m any
	switch family {
	case "consolidation_plans", "consolidation_selections", "consolidation_group_heads", "consolidation_reference_sets", "consolidation_references":
		m, err = erasureBasisRemainingConsolidation(ctx, tx, &f, p)
	case "maintenance_jobs":
		m, err = erasureBasisRemainingMaintenance(ctx, tx, &f, p[0].(string))
	case "embedding_generations", "embedding_reindex_items", "procedure_environment_commands", "procedure_environment_heads", "intake_outbox", "client_attribution", "source_lifecycle_receipts", "source_retention_receipts":
		m, err = erasureBasisRemainingSmall(ctx, tx, &f, p)
	case "erasure_procedure_roots":
		m, err = erasureBasisRemainingProcedureRoot(ctx, tx, &f, p)
	default:
		err = errErasureBasisRemaining
	}
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisRemainingAdd(ctx context.Context, f *erasureBasisSourceFact, predicate, family string, rev int64, p ...any) error {
	return erasureBasisCPAdd(ctx, &f.Relations, predicate, family, rev, p...)
}
func erasureBasisRemainingBool(ctx context.Context, tx erasureBasisReader, q string, p ...any) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, q, p...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errErasureBasisRemaining
	}
	return nil
}

// Both the selected projection and its raw content columns are measured before
// hydration. SQL names and expressions come exclusively from this closed switch.
func erasureBasisRemainingProjection(ctx context.Context, tx erasureBasisReader, family, where, projection, valid string, p []any) (map[string]any, error) {
	var count, size, good int64
	q := `SELECT count(*),coalesce(max(length(CAST(` + projection + ` AS BLOB))),0),coalesce(min(CASE WHEN ` + valid + ` THEN 1 ELSE 0 END),0) FROM ` + family + ` n WHERE ` + where
	if err := tx.QueryRowContext(ctx, q, p...).Scan(&count, &size, &good); err != nil {
		return nil, err
	}
	if count != 1 || size < 2 || size > 8192 || good != 1 {
		return nil, errErasureBasisRemaining
	}
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT `+projection+` FROM `+family+` n WHERE `+where, p...).Scan(&raw); err != nil {
		return nil, err
	}
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	m["historical_admission_available"] = false
	return m, nil
}
func erasureBasisRemainingInt(m map[string]any, name string) (int64, error) {
	n, ok := m[name].(json.Number)
	if !ok {
		return 0, errErasureBasisRemaining
	}
	return n.Int64()
}
func erasureBasisRemainingText(m map[string]any, name string) string {
	s, _ := m[name].(string)
	return s
}

func erasureBasisRemainingSmall(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	var where, projection, valid string
	switch f.Family {
	case "embedding_generations":
		where = "n.id=?"
		projection = `json_object('id',n.id,'model_id',n.model_id,'model_revision',n.model_revision,'dimensions',n.dimensions,'adapter_version',n.adapter_version,'preparation',n.preparation,'status',n.status,'created_at',n.created_at)`
		valid = `typeof(n.id)='integer' AND n.id>0 AND typeof(n.dimensions)='integer' AND n.dimensions BETWEEN 1 AND 8192 AND typeof(n.created_at)='integer' AND typeof(n.model_id)='text' AND length(n.model_id)>0 AND typeof(n.model_revision)='text' AND typeof(n.adapter_version)='text' AND length(n.adapter_version)>0 AND typeof(n.preparation)='text' AND n.status IN ('building','active','retired')`
	case "embedding_reindex_items":
		where = "n.generation_id=? AND n.atom_id=?"
		projection = `json_object('generation_id',n.generation_id,'atom_id',n.atom_id,'source_revision',n.source_revision,'completed_at',n.completed_at)`
		valid = `typeof(n.generation_id)='integer' AND n.generation_id>0 AND typeof(n.source_revision)='integer' AND n.source_revision>0 AND (n.completed_at IS NULL OR typeof(n.completed_at)='integer') AND EXISTS(SELECT 1 FROM embedding_generations g WHERE g.id=n.generation_id) AND EXISTS(SELECT 1 FROM atoms a WHERE a.id=n.atom_id)`
	case "procedure_environment_commands":
		where = "n.principal=? AND n.command_id=?"
		projection = `json_object('principal',n.principal,'command_id',n.command_id,'project',n.project,'revision',n.revision,'fingerprint',n.fingerprint,'recorded_at',n.recorded_at)`
		valid = `typeof(n.principal)='text' AND length(CAST(n.principal AS BLOB)) BETWEEN 1 AND 256 AND typeof(n.project)='text' AND typeof(n.revision)='integer' AND n.revision BETWEEN 1 AND 10000 AND typeof(n.recorded_at)='integer' AND n.recorded_at>0`
	case "procedure_environment_heads":
		where = "n.project=?"
		projection = `json_object('project',n.project,'revision',n.revision)`
		valid = `typeof(n.project)='text' AND typeof(n.revision)='integer' AND n.revision BETWEEN 1 AND 10000`
	case "intake_outbox":
		where = "n.receipt_id=? AND n.consumer=?"
		projection = `json_object('receipt_id',n.receipt_id,'consumer',n.consumer,'sequence',n.sequence,'attempts',n.attempts,'leased_until',n.leased_until,'delivered_at',n.delivered_at)`
		valid = `n.consumer IN ('state','memory_policy') AND typeof(n.sequence)='integer' AND n.sequence>0 AND typeof(n.attempts)='integer' AND n.attempts>=0 AND (n.leased_until IS NULL OR typeof(n.leased_until)='integer') AND (n.delivered_at IS NULL OR typeof(n.delivered_at)='integer') AND EXISTS(SELECT 1 FROM intake_events e WHERE e.receipt_id=n.receipt_id AND e.rowid=n.sequence)`
	case "client_attribution":
		where = "n.receipt_id=?"
		projection = `json_object('receipt_id',n.receipt_id,'grant_id',n.grant_id,'grant_revision',n.grant_revision,'client_id',n.client_id,'owner_principal',n.owner_principal,'project_scope',n.project_scope,'action',n.action,'policy_revision',n.policy_revision,'policy_epoch',n.policy_epoch,'admitted_at',n.admitted_at)`
		valid = `typeof(n.grant_revision)='integer' AND n.grant_revision=1 AND typeof(n.policy_revision)='integer' AND n.policy_revision>0 AND typeof(n.policy_epoch)='integer' AND n.policy_epoch>0 AND typeof(n.admitted_at)='integer' AND n.admitted_at>0 AND EXISTS(SELECT 1 FROM client_grants g JOIN client_grant_events v ON v.grant_id=g.grant_id AND v.revision=n.grant_revision JOIN intake_events e ON e.receipt_id=n.receipt_id WHERE g.grant_id=n.grant_id AND v.kind='issued' AND n.client_id=g.client_id AND n.owner_principal=g.owner_principal AND n.project_scope=g.project_scope AND n.policy_revision=g.policy_revision AND n.policy_epoch=g.policy_epoch AND e.source_namespace='client:'||g.grant_id AND e.scopes=json_array(n.project_scope) AND e.observed_at=n.admitted_at AND n.action=CASE e.event_type WHEN 'state.change/1' THEN 'state' WHEN 'worker.result/1' THEN 'result' ELSE 'intake' END)`
	case "source_lifecycle_receipts", "source_retention_receipts":
		where = "n.receipt_id=?"
		projection = `json_object('receipt_id',n.receipt_id,'assertion_id',n.assertion_id,'assertion_version',n.assertion_version,'evidence_id',n.evidence_id,'operation',n.operation,'reason',n.reason,'policy_id',n.policy_id,'policy_version',n.policy_version,'integrity_reference',n.integrity_reference,'principal',n.principal,'command_id',n.command_id,'command_fingerprint',n.command_fingerprint,'recorded_at',n.recorded_at)`
		valid = `typeof(n.assertion_version)='integer' AND n.assertion_version BETWEEN 1 AND 1024 AND typeof(n.policy_version)='integer' AND typeof(n.recorded_at)='integer' AND n.recorded_at>0 AND length(n.principal) BETWEEN 1 AND 256 AND EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=n.assertion_id AND v.version=n.assertion_version AND v.evidence_id=n.evidence_id)`
		if f.Family == "source_lifecycle_receipts" {
			valid += ` AND n.policy_id='permitted-source-payload-v1' AND n.policy_version=1 AND ((n.operation='retain_receipt' AND n.reason IN ('expired','archived')) OR (n.operation='retract' AND n.reason='source_retracted'))`
		} else {
			projection = strings.TrimSuffix(projection, ")") + `,'state_horizon',n.state_horizon)`
			valid += ` AND n.policy_id='source-retention-v2' AND n.policy_version=2 AND typeof(n.state_horizon)='integer' AND n.state_horizon>=0 AND (n.state_horizon=0 OR n.operation IN ('expire','delete')) AND ((n.operation='age' AND n.reason='retrieval_aging') OR (n.operation='archive' AND n.reason='routine_archive') OR (n.operation='expire' AND n.reason='retention_expired') OR (n.operation='delete' AND n.reason='payload_deleted'))`
		}
	}
	m, err := erasureBasisRemainingProjection(ctx, tx, f.Family, where, projection, valid, p)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"atom_id", "receipt_id", "grant_id", "command_id", "assertion_id", "evidence_id", "integrity_reference"} {
		if id, ok := m[name].(string); ok && domain.ValidateID(id) != nil {
			return nil, errErasureBasisRemaining
		}
	}
	for _, name := range []string{"fingerprint", "command_fingerprint"} {
		if hash, ok := m[name].(string); ok && !validSHA256(hash) {
			return nil, errErasureBasisRemaining
		}
	}
	switch f.Family {
	case "embedding_generations":
		dimensions, e := erasureBasisRemainingInt(m, "dimensions")
		if e != nil {
			return nil, e
		}
		identity := domain.EmbeddingIdentity{ModelID: erasureBasisRemainingText(m, "model_id"), ModelRevision: erasureBasisRemainingText(m, "model_revision"), Dimensions: int(dimensions), AdapterVersion: erasureBasisRemainingText(m, "adapter_version"), Preparation: erasureBasisRemainingText(m, "preparation")}
		if identity.Validate() != nil {
			return nil, errErasureBasisRemaining
		}
	case "embedding_reindex_items":
		rev, e := erasureBasisRemainingInt(m, "source_revision")
		if e != nil {
			return nil, e
		}
		generation := p[0].(int64)
		if err = erasureBasisRemainingAdd(ctx, f, "generation", "embedding_generations", 0, generation); err == nil {
			err = erasureBasisRemainingAdd(ctx, f, "source", "atoms", rev, p[1])
		}
	case "procedure_environment_commands", "procedure_environment_heads":
		project := erasureBasisRemainingText(m, "project")
		rev, e := erasureBasisRemainingInt(m, "revision")
		if e != nil || !scopepolicy.ScopeID(project) || !strings.HasPrefix(project, "project:") {
			return nil, errErasureBasisRemaining
		}
		if err = erasureBasisRemainingBool(ctx, tx, `SELECT count(*) BETWEEN 1 AND 10000 AND coalesce(max(length(CAST(principal AS BLOB))),0)<=256 AND coalesce(max(length(CAST(command_id AS BLOB))),0)=36 AND coalesce(max(length(CAST(fingerprint AS BLOB))),0)=64 FROM procedure_environment_commands WHERE project=?`, project); err != nil {
			return nil, err
		}
		head, e := erasureBasisReaderLoadProcedureEnvironment(ctx, tx, project)
		if e != nil || int64(head) < rev {
			return nil, errErasureBasisRemaining
		}
		if f.Family == "procedure_environment_commands" {
			err = erasureBasisRemainingAdd(ctx, f, "environment", "procedure_environment_heads", int64(head), project)
		} else {
			var principal, command string
			err = tx.QueryRowContext(ctx, `SELECT principal,command_id FROM procedure_environment_commands WHERE project=? AND revision=?`, project, rev).Scan(&principal, &command)
			if err == nil {
				err = erasureBasisRemainingAdd(ctx, f, "head", "procedure_environment_commands", rev, principal, command)
			}
		}
		f.NativeRevision = rev
	case "intake_outbox", "client_attribution":
		id := p[0].(string)
		_, _, err = erasureBasisReadIntake(ctx, tx, id)
		if err == nil {
			err = erasureBasisRemainingAdd(ctx, f, "event", "intake_events", 1, id)
		}
		if err == nil && f.Family == "client_attribution" {
			grant := erasureBasisRemainingText(m, "grant_id")
			err = erasureBasisRemainingAdd(ctx, f, "grant_issuance", "client_grant_events", 1, grant, int64(1))
		}
	case "source_lifecycle_receipts", "source_retention_receipts":
		id := erasureBasisRemainingText(m, "assertion_id")
		rev, e := erasureBasisRemainingInt(m, "assertion_version")
		if e != nil {
			return nil, e
		}
		evidence := erasureBasisRemainingText(m, "evidence_id")
		// The original intake reader verifies retention markers or their real GC seal.
		intake, edges, e := erasureBasisReadIntake(ctx, tx, evidence)
		err = e
		if err == nil && (erasureBasisRemainingText(m, "operation") == "retain_receipt" || erasureBasisRemainingText(m, "operation") == "delete") {
			if intake.PayloadState != "receipt" {
				return nil, errErasureBasisRemaining
			}
			matched := false
			for _, edge := range edges {
				if edge.Predicate == "first_redaction" || edge.Predicate == "redaction" {
					matched = true
				}
				if edge.Predicate == "retention" {
					expected, x := encodeErasureBasisNativeKey(ctx, f.Family, p)
					if x != nil {
						return nil, x
					}
					matched = matched || (edge.TargetFamily == f.Family && edge.TargetNativeKey == expected)
				}
			}
			if !matched {
				return nil, errErasureBasisRemaining
			}
		}
		if err == nil {
			err = erasureBasisRemainingAdd(ctx, f, "assertion", "assertion_versions", rev, id, rev)
		}
		if err == nil {
			err = erasureBasisRemainingAdd(ctx, f, "source", "evidence_records", 1, evidence)
		}
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

func erasureBasisRemainingProcedureRoot(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	receipt, id := p[0].(string), p[1].(string)
	if domain.ValidateID(receipt) != nil || domain.ValidateID(id) != nil {
		return nil, errErasureBasisRemaining
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_procedure_roots WHERE receipt_id=? AND candidate_id=?`, 0, p...); err != nil {
		return nil, err
	}
	var rev, seq int64
	if err := tx.QueryRowContext(ctx, `SELECT r.expected_revision,e.sequence FROM erasure_procedure_roots r JOIN erasure_receipts e USING(receipt_id) WHERE r.receipt_id=? AND r.candidate_id=? AND typeof(r.expected_revision)='integer'`, p...).Scan(&rev, &seq); err != nil {
		return nil, err
	}
	if rev < 1 || rev > 32 || seq < 1 {
		return nil, errErasureBasisRemaining
	}
	c := erasureBasisCPConfig{"procedure", "candidate_id", "procedure", "recipe", 32, 2048, 32768, 32768}
	if _, _, _, err := erasureBasisCPReadVersion(ctx, tx, c, id, rev); err != nil {
		return nil, err
	}
	if err := erasureBasisRemainingBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind='procedure' AND object_id=? AND object_revision=?)`, receipt, id, rev); err != nil {
		return nil, err
	}
	for _, r := range []struct {
		predicate, family string
		revision          int64
		parts             []any
	}{{"receipt", "erasure_receipts", 0, []any{seq}}, {"root", "procedure_versions", rev, []any{id, rev}}, {"object", "erasure_objects", 0, []any{receipt, "procedure", id, rev}}} {
		if err := erasureBasisRemainingAdd(ctx, f, r.predicate, r.family, r.revision, r.parts...); err != nil {
			return nil, err
		}
	}
	return map[string]any{"receipt_id": receipt, "candidate_id": id, "expected_revision": rev, "historical_admission_available": false}, nil
}

// A marker is accepted only through the immutable first-redaction PK and the
// native GC verifier. A later overlapping erasure cannot become a new origin.
func erasureBasisRemainingSeal(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, family, kind, id string) (bool, error) {
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+family+` WHERE copy_kind=? AND copy_id=? AND copy_revision=1`, kind, id).Scan(&count); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	if count != 1 {
		return false, errErasureBasisRemaining
	}
	key, err := encodeErasureBasisNativeKey(ctx, family, []any{kind, id, int64(1)})
	if err != nil {
		return false, err
	}
	if _, err = captureErasureBasisLedgerUsing(ctx, tx, family, key); err != nil {
		return false, err
	}
	err = erasureBasisRemainingAdd(ctx, f, "first_redaction", family, 0, kind, id, int64(1))
	return true, err
}

func erasureBasisRemainingMaintenance(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, id string) (any, error) {
	if domain.ValidateID(id) != nil {
		return nil, errErasureBasisRemaining
	}
	// No scanMaintenance hydration occurs until every body and identity column is bounded.
	valid := `length(CAST(principal AS BLOB)) BETWEEN 1 AND 256 AND (lease_token IS NULL OR length(CAST(lease_token AS BLOB))=36) AND (terminal_code IS NULL OR length(CAST(terminal_code AS BLOB))<=32) AND length(CAST(selector AS BLOB)) BETWEEN 2 AND 2048 AND json_valid(selector) AND json_type(selector)='object' AND length(CAST(scopes AS BLOB)) BETWEEN 2 AND 2048 AND json_valid(scopes) AND json_type(scopes)='array' AND length(CAST(handler AS BLOB)) BETWEEN 1 AND 128 AND typeof(handler_version)='integer' AND handler_version BETWEEN 1 AND 65535 AND length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 128 AND length(fingerprint)=64 AND length(CAST(sources AS BLOB)) BETWEEN 2 AND 4096 AND json_valid(sources) AND json_type(sources)='array' AND length(CAST(dependency_token AS BLOB))<=1024 AND length(CAST(input AS BLOB)) BETWEEN 2 AND 32768 AND json_valid(input) AND (result IS NULL OR (length(CAST(result AS BLOB)) BETWEEN 1 AND 32768 AND json_valid(result))) AND typeof(priority)='integer' AND priority BETWEEN 0 AND 3 AND typeof(attempts)='integer' AND attempts BETWEEN 0 AND 5 AND typeof(created_at)='integer' AND typeof(eligible_at)='integer' AND typeof(accounted_bytes)='integer' AND accounted_bytes BETWEEN 32768 AND 98304 AND ((state='running' AND typeof(lease_until)='integer' AND lease_token IS NOT NULL AND finished_at IS NULL) OR (state='pending' AND lease_until IS NULL AND lease_token IS NULL AND finished_at IS NULL) OR (state IN ('succeeded','cancelled','failed') AND lease_until IS NULL AND lease_token IS NULL AND typeof(finished_at)='integer')) AND ((state='succeeded' AND result IS NOT NULL AND terminal_code IS NULL) OR (state IN ('cancelled','failed') AND result IS NULL AND terminal_code IN ('cancelled','stale','retry_exhausted','handler_failed')) OR (state IN ('pending','running') AND result IS NULL AND terminal_code IS NULL))`
	var good bool
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(min(CASE WHEN `+valid+` THEN 1 ELSE 0 END),0)=1 AND count(*)=1 FROM maintenance_jobs WHERE job_id=?`, id).Scan(&good); err != nil {
		return nil, err
	}
	if !good {
		return nil, errErasureBasisRemaining
	}
	j, err := scanMaintenance(tx.QueryRowContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE job_id=?`, id))
	if err != nil {
		return nil, err
	}
	if !validSHA256(j.Fingerprint) || !scopepolicy.Text(j.Principal) || (j.LeaseToken.Valid && domain.ValidateID(j.LeaseToken.String) != nil) {
		return nil, errErasureBasisRemaining
	}
	sealed, err := erasureBasisRemainingSeal(ctx, tx, f, "erasure_operational_redactions", "maintenance_job", id)
	if err != nil {
		return nil, err
	}
	r, err := j.request()
	if err != nil {
		return nil, err
	}
	canonical, raw, err := canonicalMaintenance(r)
	if err != nil {
		return nil, err
	}
	// The native GC marker is emitted by SQLite json_object, not by the
	// original request canonicalizer. The verified first seal above proves its
	// exact bytes; only an unredacted input must match original canonical JSON.
	if maintenanceJSON(canonical.Selector) != j.Selector || maintenanceJSON(canonical.Scopes) != j.Scopes || maintenanceJSON(canonical.Sources) != j.Sources || (!sealed && string(canonical.Input) != j.Input) {
		return nil, errErasureBasisRemaining
	}
	if !sealed && (maintenanceFingerprint(raw) != j.Fingerprint || maintenanceCharge(j.Principal, canonical) != j.Accounted) {
		return nil, errErasureBasisRemaining
	}
	if err = erasureBasisCheckMaintenanceProjection(ctx, tx, id, canonical.Sources); err != nil {
		return nil, err
	}
	for _, source := range canonical.Sources {
		var family string
		parts := []any{source.ID}
		switch source.Kind {
		case "atom":
			family = "atoms"
		case "evidence":
			family = "evidence_records"
			if source.Revision != 1 {
				return nil, errErasureBasisRemaining
			}
		case "assertion":
			family = "assertion_versions"
			parts = append(parts, source.Revision)
		case "temporal":
			family = "temporal_frames"
			parts = append(parts, source.Revision)
		case "knowledge":
			family = "knowledge_versions"
			parts = append(parts, source.Revision)
		}
		where := "id=?"
		switch source.Kind {
		case "evidence":
			where = "evidence_id=?"
		case "assertion":
			where = "assertion_id=? AND version=?"
		case "temporal":
			where = "timeline_id=? AND revision=?"
		case "knowledge":
			where = "knowledge_id=? AND revision=?"
		}
		if family == "" {
			return nil, errErasureBasisRemaining
		}
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM `+family+` WHERE `+where, 0, parts...); err != nil {
			return nil, err
		}
		if err = erasureBasisRemainingAdd(ctx, f, "source", family, source.Revision, parts...); err != nil {
			return nil, err
		}
	}
	return map[string]any{"job_id": j.ID, "principal": j.Principal, "handler": j.Handler, "handler_version": j.Version, "idempotency_key": j.Key, "fingerprint": j.Fingerprint, "state": j.State, "attempts": j.Attempts, "priority": j.Priority, "created_at": j.Created, "eligible_at": j.Eligible, "lease_until": j.LeaseUntil, "lease_token": j.LeaseToken, "terminal_code": j.TerminalCode, "finished_at": j.Finished, "accounted_bytes": j.Accounted, "selector_sha256": knowledgeHash([]byte(j.Selector)), "scopes_sha256": knowledgeHash([]byte(j.Scopes)), "sources_sha256": knowledgeHash([]byte(j.Sources)), "dependency_token_sha256": knowledgeHash([]byte(j.Token)), "original_commitments_available": !sealed, "historical_admission_available": false}, nil
}

func erasureBasisRemainingConsolidation(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, p []any) (any, error) {
	var kind, principal, id string
	switch f.Family {
	case "consolidation_plans":
		kind, principal, id = "plan", p[0].(string), p[1].(string)
	case "consolidation_selections":
		kind, principal, id = "selection", p[0].(string), p[1].(string)
	case "consolidation_reference_sets", "consolidation_references":
		kind, principal, id = p[0].(string), p[1].(string), p[2].(string)
	case "consolidation_group_heads":
		m, err := erasureBasisRemainingProjection(ctx, tx, f.Family, `n.principal=? AND n.namespace=? AND n.group_id=?`, `json_object('principal',n.principal,'namespace',n.namespace,'group_id',n.group_id,'fingerprint',n.fingerprint,'consolidation_id',n.consolidation_id)`, `length(n.principal) BETWEEN 1 AND 128 AND length(n.group_id) BETWEEN 1 AND 128 AND length(n.consolidation_id) BETWEEN 1 AND 128 AND EXISTS(SELECT 1 FROM consolidation_plans p WHERE p.principal=n.principal AND p.consolidation_id=n.consolidation_id)`, p)
		if err != nil {
			return nil, err
		}
		if !validSHA256(erasureBasisRemainingText(m, "namespace")) || !validSHA256(erasureBasisRemainingText(m, "fingerprint")) {
			return nil, errErasureBasisRemaining
		}
		if err = erasureBasisRemainingBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM consolidation_references WHERE copy_kind='plan' AND principal=? AND copy_id=? AND group_id=?)`, p[0], erasureBasisRemainingText(m, "consolidation_id"), p[2]); err != nil {
			return nil, err
		}
		err = erasureBasisRemainingAdd(ctx, f, "plan", "consolidation_plans", 1, p[0], erasureBasisRemainingText(m, "consolidation_id"))
		return m, err
	}
	if (kind != "plan" && kind != "selection") || !scopepolicy.Text(principal) || len(principal) > 128 || !scopepolicy.Text(id) || len(id) > 128 {
		return nil, errErasureBasisRemaining
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_refs AS BLOB))),0) FROM consolidation_reference_sets WHERE copy_kind=? AND principal=? AND copy_id=?`, 131072, kind, principal, id); err != nil {
		return nil, err
	}
	var count, size, good int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(group_id AS BLOB)),length(CAST(source_id AS BLOB)))),0),coalesce(min(CASE WHEN typeof(source_version)='integer' AND ((source_kind='evidence' AND source_version=1) OR (source_kind='assertion' AND source_version BETWEEN 1 AND 1024)) THEN 1 ELSE 0 END),0) FROM consolidation_references WHERE copy_kind=? AND principal=? AND copy_id=?`, kind, principal, id).Scan(&count, &size, &good); err != nil {
		return nil, err
	}
	if count < 1 || count > 512 || size > 128 || good != 1 {
		return nil, errErasureBasisRemaining
	}
	manifest, refs, err := erasureBasisReaderConsolidationReferences(ctx, tx, kind, principal, id)
	if err != nil {
		return nil, err
	}
	parent := "consolidation_plans"
	if kind == "selection" {
		parent = "consolidation_selections"
	}
	parentID := "consolidation_id"
	if kind == "selection" {
		parentID = "selection_id"
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM `+parent+` WHERE principal=? AND `+parentID+`=?`, 0, principal, id); err != nil {
		return nil, err
	}
	if f.Family == "consolidation_references" {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM consolidation_references WHERE copy_kind=? AND principal=? AND copy_id=? AND group_id=? AND source_kind=? AND source_id=?`, 0, p...); err != nil {
			return nil, err
		}
		for _, ref := range refs {
			if ref.GroupID == p[3] && ref.Kind == p[4] && ref.ID == p[5] {
				if err = erasureBasisRemainingReference(ctx, tx, f, ref); err != nil {
					return nil, err
				}
				err = erasureBasisRemainingAdd(ctx, f, "manifest", "consolidation_reference_sets", 0, kind, principal, id)
				return ref, err
			}
		}
		return nil, errErasureBasisRemaining
	}
	if f.Family == "consolidation_reference_sets" {
		for _, ref := range refs {
			if err = erasureBasisRemainingReference(ctx, tx, f, ref); err != nil {
				return nil, err
			}
			if err = erasureBasisRemainingAdd(ctx, f, "reference", "consolidation_references", 0, kind, principal, id, ref.GroupID, ref.Kind, ref.ID); err != nil {
				return nil, err
			}
		}
		err = erasureBasisRemainingAdd(ctx, f, "copy", parent, 1, principal, id)
		return map[string]any{"copy_kind": kind, "principal": principal, "copy_id": id, "source_count": len(refs), "source_refs_sha256": knowledgeHash([]byte(manifest))}, err
	}
	// Exact original producer commitments are checked only when no first GC seal exists.
	columns := `principal,consolidation_id,fingerprint,selector,request,job_id,plan_digest,candidate,candidate_digest,application_command,application`
	if kind == "selection" {
		columns = `principal,selection_id,fingerprint,namespace,selector,request,receipt,receipt_digest`
	}
	identityColumn := "consolidation_id"
	if kind == "selection" {
		identityColumn = "selection_id"
	}
	bound := `max(length(CAST(principal AS BLOB)),length(CAST(` + identityColumn + ` AS BLOB)),length(CAST(fingerprint AS BLOB)),length(CAST(selector AS BLOB)),length(CAST(request AS BLOB))`
	if kind == "plan" {
		bound += `,length(CAST(job_id AS BLOB)),length(CAST(plan_digest AS BLOB)),coalesce(length(CAST(candidate_digest AS BLOB)),0),coalesce(length(CAST(application_command AS BLOB)),0),coalesce(length(CAST(candidate AS BLOB)),0),coalesce(length(CAST(application AS BLOB)),0))`
	} else {
		bound += `,length(CAST(namespace AS BLOB)),length(CAST(receipt_digest AS BLOB)),length(CAST(receipt AS BLOB)))`
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(`+bound+`),0) FROM `+parent+` WHERE principal=? AND `+identityColumn+`=?`, 32768, principal, id); err != nil {
		return nil, err
	}
	sealed, err := erasureBasisRemainingSeal(ctx, tx, f, "erasure_retained_redactions", "consolidation_"+kind, erasureConsolidationID(principal, kind, id))
	if err != nil {
		return nil, err
	}
	m := map[string]any{"principal": principal, "copy_id": id, "copy_kind": kind, "original_commitments_available": !sealed, "historical_admission_available": false, "source_refs_sha256": knowledgeHash([]byte(manifest))}
	var request, selector string
	if kind == "plan" {
		var r consolidationPlan
		err = tx.QueryRowContext(ctx, `SELECT `+columns+` FROM `+parent+` WHERE principal=? AND consolidation_id=?`, principal, id).Scan(&r.Principal, &r.ID, &r.Fingerprint, &r.Selector, &r.Request, &r.Job, &r.Digest, &r.Candidate, &r.CandidateDigest, &r.Command, &r.Application)
		if err != nil {
			return nil, err
		}
		if !validSHA256(r.Fingerprint) || !validSHA256(r.Digest) || domain.ValidateID(r.Job) != nil || r.Candidate.Valid != r.CandidateDigest.Valid || r.Command.Valid != r.Application.Valid || r.Application.Valid && !r.Candidate.Valid || r.CandidateDigest.Valid && !validSHA256(r.CandidateDigest.String) || r.Command.Valid && domain.ValidateID(r.Command.String) != nil {
			return nil, errErasureBasisRemaining
		}
		if !sealed {
			var q consolidation.Request
			if consolidation.Decode([]byte(r.Request), &q) != nil || consolidation.ValidateRequest(q, true) != nil || q.ID != id || consolidationDigest(r) != r.Digest || r.Candidate.Valid && knowledgeHash([]byte(r.Candidate.String)) != r.CandidateDigest.String {
				return nil, errErasureBasisRemaining
			}
		}
		if !sealed && r.Application.Valid {
			var application consolidation.ApplicationReceipt
			if consolidation.Decode([]byte(r.Application.String), &application) != nil || application.ID != id || application.CommandID != r.Command.String || len(application.Knowledge) < 1 || len(application.Knowledge) > 512 {
				return nil, errErasureBasisRemaining
			}
			for _, receipt := range application.Knowledge {
				if domain.ValidateID(receipt.KnowledgeID) != nil {
					return nil, errErasureBasisRemaining
				}
			}
		}
		request, selector = r.Request, r.Selector
		m["fingerprint"] = r.Fingerprint
		m["plan_digest"] = r.Digest
		m["job_id"] = r.Job
		m["candidate_digest"] = r.CandidateDigest
		m["application_command"] = r.Command
		var jobs int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM maintenance_jobs WHERE job_id=?`, r.Job).Scan(&jobs); err != nil {
			return nil, err
		}
		if jobs == 1 {
			if err = erasureBasisRemainingBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM maintenance_jobs WHERE job_id=? AND principal=? AND idempotency_key=?)`, r.Job, principal, "consolidation:"+id); err != nil {
				return nil, err
			}
			if err = erasureBasisRemainingAdd(ctx, f, "job", "maintenance_jobs", 0, r.Job); err != nil {
				return nil, err
			}
		}
	} else {
		var r consolidationSelection
		err = tx.QueryRowContext(ctx, `SELECT `+columns+` FROM `+parent+` WHERE principal=? AND selection_id=?`, principal, id).Scan(&r.Principal, &r.ID, &r.Fingerprint, &r.Namespace, &r.Selector, &r.Request, &r.Receipt, &r.Digest)
		if err != nil {
			return nil, err
		}
		if !validSHA256(r.Fingerprint) || !validSHA256(r.Namespace) || !validSHA256(r.Digest) {
			return nil, errErasureBasisRemaining
		}
		if !sealed {
			if _, err = selectionReceipt(r); err != nil {
				return nil, err
			}
			var q consolidation.SelectionRequest
			if consolidation.Decode([]byte(r.Request), &q) != nil || consolidation.ValidateSelection(q) != nil || q.ID != id {
				return nil, errErasureBasisRemaining
			}
		}

		request, selector = r.Request, r.Selector
		m["fingerprint"] = r.Fingerprint
		m["namespace"] = r.Namespace
		m["receipt_digest"] = r.Digest
	}
	if !sealed {
		var s scopepolicy.Selector
		if len(selector) > 2048 || json.Unmarshal([]byte(selector), &s) != nil {
			return nil, errErasureBasisRemaining
		}
		operation := "consolidate"
		var q any
		if kind == "plan" {
			var r consolidation.Request
			if consolidation.Decode([]byte(request), &r) != nil {
				return nil, errErasureBasisRemaining
			}
			q = r
		} else {
			var r consolidation.SelectionRequest
			if consolidation.Decode([]byte(request), &r) != nil {
				return nil, errErasureBasisRemaining
			}
			q = r
			operation = "consolidation_select"
			raw, e := json.Marshal(struct {
				Selector *scopepolicy.Selector
				Handler  string
			}{selectionCanonical(&s), r.Handler.ID})
			if e != nil || knowledgeHash(raw) != m["namespace"] {
				return nil, errErasureBasisRemaining
			}
		}
		_, fingerprint, e := knowledgeRequest(principal, &s, operation, q)
		if e != nil || fingerprint != m["fingerprint"] {
			return nil, errErasureBasisRemaining
		}
		if err = erasureBasisRemainingBool(ctx, tx, `SELECT EXISTS(SELECT 1 FROM consolidation_reference_values WHERE copy_kind=? AND principal=? AND copy_id=? AND source_refs=?)`, kind, principal, id, manifest); err != nil {
			return nil, err
		}
		m["request_sha256"] = knowledgeHash([]byte(request))
		m["selector_sha256"] = knowledgeHash([]byte(selector))
	}
	if err = erasureBasisRemainingAdd(ctx, f, "manifest", "consolidation_reference_sets", 0, kind, principal, id); err != nil {
		return nil, err
	}
	f.NativeRevision = 1
	return m, nil
}
func erasureBasisRemainingReference(ctx context.Context, tx erasureBasisReader, f *erasureBasisSourceFact, r consolidationReference) error {
	if domain.ValidateID(r.ID) != nil {
		return errErasureBasisRemaining
	}
	family := "evidence_records"
	parts := []any{r.ID}
	where := "evidence_id=?"
	if r.Kind == "assertion" {
		family = "assertion_versions"
		parts = append(parts, int64(r.Version))
		where = "assertion_id=? AND version=?"
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM `+family+` WHERE `+where, 0, parts...); err != nil {
		return err
	}
	return erasureBasisRemainingAdd(ctx, f, "source", family, int64(r.Version), parts...)
}

func captureErasureBasisRemaining(ctx context.Context, tx *sql.Tx, family, key string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisRemainingUsing(ctx, reader, family, key)
}
