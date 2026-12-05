package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Read-only native capture. This does not establish original authorization,
// complete discovery, writer enrollment, or issuance activation. Child work is
// bounded by the producers' 512 Usage witnesses and 256 Solo source declarations.
func captureErasureBasisUsageSoloUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"usage_outcomes", "usage_outcome_dependencies", "erasure_usage_outcome_redactions", "solo_targets", "solo_payloads", "solo_payload_sources", "solo_payload_seals", "solo_payload_redactions"}, family) {
		return zero, errErasureBasisSource
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	var metadata any
	relations := []erasureBasisSourceRelation{}
	revision := int64(0)
	add := func(predicate, target string, rev int64, values ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, target, rev, values...)
		if e == nil {
			relations = append(relations, r)
		}
		return e
	}
	switch family {
	case "usage_outcomes", "usage_outcome_dependencies", "erasure_usage_outcome_redactions":
		id := parts[0].(string)
		if family == "erasure_usage_outcome_redactions" {
			if id != "observation" || parts[2].(int64) != 1 {
				return zero, errErasureBasisSource
			}
			id = parts[1].(string)
		}
		m, deps, seal, e := erasureBasisUsageRead(ctx, tx, id)
		if e != nil {
			return zero, e
		}
		switch family {
		case "usage_outcomes":
			metadata, revision = m, 1
			for _, d := range deps {
				r, e := erasureBasisUsageDependency(ctx, tx, d)
				if e != nil {
					return zero, e
				}
				relations = append(relations, r)
			}
			if seal != nil {
				err = add("redaction", "erasure_usage_outcome_redactions", 0, "observation", id, int64(1))
			}
		case "usage_outcome_dependencies":
			d := erasureObjectKey{parts[1].(string), parts[2].(string), parts[3].(int64)}
			if !slices.Contains(deps, d) {
				return zero, errErasureBasisSource
			}
			metadata = struct {
				Observation string           `json:"observation_id"`
				Dependency  erasureObjectKey `json:"dependency"`
			}{id, d}
			err = add("observation", "usage_outcomes", 1, id)
			if err == nil {
				var r erasureBasisSourceRelation
				r, err = erasureBasisUsageDependency(ctx, tx, d)
				relations = append(relations, r)
			}
		case "erasure_usage_outcome_redactions":
			if seal == nil {
				return zero, errErasureBasisSource
			}
			metadata = seal
			err = add("observation", "usage_outcomes", 1, id)
			if err == nil {
				err = add("receipt", "erasure_receipts", 0, seal.Sequence)
			}
			if err == nil {
				err = add("object", "erasure_objects", 0, seal.Receipt, "usage_outcome", id, int64(1))
			}
		}
	case "solo_targets":
		id := parts[0].(string)
		metadata, err = erasureBasisSoloTarget(ctx, tx, id)
	case "solo_payloads", "solo_payload_sources", "solo_payload_seals", "solo_payload_redactions":
		id := parts[0].(string)
		p, sources, e := erasureBasisSoloRead(ctx, tx, id)
		if e != nil {
			return zero, e
		}
		m := erasureBasisSoloMetadata{p.ID, p.Core, p.Principal, p.Project, p.Epoch, p.State, p.Digest, p.At, p.SourceCount, p.SourcesDigest}
		switch family {
		case "solo_payloads":
			metadata, revision = m, 1
			err = add("source_seal", "solo_payload_seals", 0, id)
			for _, s := range sources {
				if err != nil {
					break
				}
				err = add("source", "solo_payload_sources", 0, id, s.TargetRefID, s.Revision, s.Role)
			}
			if err == nil {
				var rr []erasureBasisSourceRelation
				rr, err = erasureBasisSoloOrigins(ctx, tx, p)
				relations = append(relations, rr...)
			}
			if err == nil && p.State == "receipt_redacted" {
				err = add("redaction", "solo_payload_redactions", 0, id)
			}
		case "solo_payload_sources":
			var found *soloRetainedSource
			for i := range sources {
				s := &sources[i]
				if s.TargetRefID == parts[1].(string) && s.Revision == parts[2].(int64) && s.Role == parts[3].(string) {
					found = s
					break
				}
			}
			if found == nil {
				return zero, errErasureBasisSource
			}
			metadata = struct {
				Payload string            `json:"payload_id"`
				Source  soloPayloadSource `json:"source"`
			}{id, found.soloPayloadSource}
			err = add("payload", "solo_payloads", 1, id)
			if err == nil {
				err = add("target", "solo_targets", 0, found.TargetRefID)
			}
			if err == nil {
				var r erasureBasisSourceRelation
				r, err = erasureBasisSoloHistorical(ctx, tx, *found)
				relations = append(relations, r)
			}
		case "solo_payload_seals":
			metadata = struct {
				Payload string `json:"payload_id"`
				Count   int    `json:"source_count"`
				Digest  string `json:"sources_digest"`
			}{id, p.SourceCount, p.SourcesDigest}
			err = add("payload", "solo_payloads", 1, id)
			for _, s := range sources {
				if err != nil {
					break
				}
				err = add("source", "solo_payload_sources", 0, id, s.TargetRefID, s.Revision, s.Role)
			}
		case "solo_payload_redactions":
			if p.State != "receipt_redacted" {
				return zero, errErasureBasisSource
			}
			var r erasureBasisSoloRedaction
			err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(payload_id)+length(receipt_id)+length(object_kind)+length(original_digest)),0) FROM solo_payload_redactions WHERE payload_id=?`, 160, id)
			if err == nil {
				err = tx.QueryRowContext(ctx, `SELECT m.payload_id,m.receipt_id,m.object_kind,m.object_revision,m.original_digest,m.redacted_at,r.sequence FROM solo_payload_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id WHERE m.payload_id=?`, id).Scan(&r.Payload, &r.Receipt, &r.Kind, &r.Revision, &r.Digest, &r.At, &r.Sequence)
			}
			if err == nil && (r.Kind != "solo_payload" || r.Revision != 1 || r.Digest != p.Digest || r.At < p.At || r.Sequence < 1 || domain.ValidateID(r.Receipt) != nil) {
				err = errErasureBasisSource
			}
			metadata = r
			if err == nil {
				err = add("payload", "solo_payloads", 1, id)
			}
			if err == nil {
				err = add("receipt", "erasure_receipts", 0, r.Sequence)
			}
			if err == nil {
				err = add("object", "erasure_objects", 0, r.Receipt, "solo_payload", id, int64(1))
			}
		}
	}
	if err != nil {
		return zero, err
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return erasureBasisSourceFact{family, nativeKey, revision, raw, knowledgeHash(raw), relations}, nil
}

type erasureBasisUsageMetadata struct {
	ID             string `json:"observation_id"`
	Principal      string `json:"principal"`
	Command        string `json:"command_id"`
	Event          string `json:"event_id"`
	Output         string `json:"output_id"`
	Knowledge      string `json:"knowledge_id"`
	Revision       int64  `json:"knowledge_revision"`
	Fingerprint    string `json:"command_fingerprint"`
	PayloadHash    string `json:"payload_sha256"`
	Count          int    `json:"dependency_count"`
	DependencyHash string `json:"dependency_sha256"`
	Recorded       int64  `json:"recorded_at"`
	State          string `json:"payload_state"`
}

type erasureBasisUsageRedaction struct {
	Receipt      string `json:"receipt_id"`
	ObjectKind   string `json:"object_kind"`
	ID           string `json:"object_id"`
	Revision     int64  `json:"object_revision"`
	CopyKind     string `json:"copy_kind"`
	CopyID       string `json:"copy_id"`
	CopyRevision int64  `json:"copy_revision"`
	Bytes        int64  `json:"payload_bytes"`
	At           int64  `json:"redacted_at"`
	Sequence     int64  `json:"receipt_sequence"`
}

func erasureBasisUsageRead(ctx context.Context, tx erasureBasisReader, id string) (erasureBasisUsageMetadata, []erasureObjectKey, *erasureBasisUsageRedaction, error) {
	var m erasureBasisUsageMetadata
	fail := func(e error) (erasureBasisUsageMetadata, []erasureObjectKey, *erasureBasisUsageRedaction, error) {
		return m, nil, nil, e
	}
	if domain.ValidateID(id) != nil {
		return fail(errErasureBasisSource)
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(principal AS BLOB))+length(observation_id)+length(command_id)+length(event_id)+length(output_id)+length(knowledge_id)+length(command_fingerprint)+length(payload_sha256)+length(dependency_sha256)),0) FROM usage_outcomes WHERE observation_id=?`, 628, id); err != nil {
		return fail(err)
	}
	var payloadBytes, childCount, childSize int
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(payload AS BLOB)),(SELECT count(*) FROM usage_outcome_dependencies WHERE observation_id=u.observation_id),(SELECT coalesce(max(length(dependency_kind)+length(dependency_id)),0) FROM usage_outcome_dependencies WHERE observation_id=u.observation_id) FROM usage_outcomes u WHERE observation_id=?`, id).Scan(&payloadBytes, &childCount, &childSize)
	if err != nil {
		return fail(err)
	}
	if payloadBytes < 1 || payloadBytes > 24576 || childCount < 1 || childCount > 512 || childSize > 64 {
		return fail(errErasureBasisSource)
	}
	err = tx.QueryRowContext(ctx, `SELECT observation_id,principal,command_id,event_id,output_id,knowledge_id,knowledge_revision,command_fingerprint,payload_sha256,dependency_count,dependency_sha256,recorded_at FROM usage_outcomes WHERE observation_id=?`, id).Scan(&m.ID, &m.Principal, &m.Command, &m.Event, &m.Output, &m.Knowledge, &m.Revision, &m.Fingerprint, &m.PayloadHash, &m.Count, &m.DependencyHash, &m.Recorded)
	if err != nil {
		return fail(err)
	}
	for _, s := range []string{m.ID, m.Command, m.Event, m.Output, m.Knowledge} {
		if domain.ValidateID(s) != nil {
			return fail(errErasureBasisSource)
		}
	}
	if !scopepolicy.Text(m.Principal) || len(m.Principal) > 256 || m.Revision < 1 || m.Revision > domain.MaxKnowledgeRevisions || m.Count != childCount || m.Event == m.Output || m.Recorded < 1 || !validSHA256(m.Fingerprint) || !validSHA256(m.PayloadHash) || !validSHA256(m.DependencyHash) {
		return fail(errErasureBasisSource)
	}
	identity, _ := json.Marshal([]string{"quipu.usage-outcome/1", m.Principal, m.Command})
	hash := knowledgeHash(identity)
	if id != hash[:8]+"-"+hash[8:12]+"-"+hash[12:16]+"-"+hash[16:20]+"-"+hash[20:32] {
		return fail(errErasureBasisSource)
	}
	deps := []erasureObjectKey{}
	err = erasureBasisReaderErasureRows(ctx, tx, `SELECT dependency_kind,dependency_id,dependency_revision FROM usage_outcome_dependencies WHERE observation_id=? ORDER BY dependency_kind,dependency_id,dependency_revision`, 512, func(rows erasureBasisRows) error {
		var d erasureObjectKey
		if e := rows.Scan(&d.Kind, &d.ID, &d.Revision); e != nil {
			return e
		}
		deps = append(deps, d)
		return nil
	}, id)
	if err != nil {
		return fail(err)
	}
	canonical, digest, err := usageOutcomeDependencyBinding(deps)
	if err != nil || !slices.Equal(canonical, deps) || digest != m.DependencyHash {
		return fail(errErasureBasisSource)
	}
	for _, d := range []erasureObjectKey{{"evidence", m.Event, 1}, {"selection", m.Output, 1}, {"knowledge", m.Knowledge, m.Revision}} {
		if !slices.Contains(deps, d) {
			return fail(errErasureBasisSource)
		}
	}
	for _, d := range deps {
		if _, e := erasureBasisUsageDependency(ctx, tx, d); e != nil {
			return fail(e)
		}
	}
	var selected, observed int64
	var knowledge string
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT k.knowledge_id,k.revision,k.recorded_at,e.observed_at FROM knowledge_selections k JOIN evidence_records e ON e.evidence_id=? WHERE k.output_id=?`, m.Event, m.Output).Scan(&knowledge, &revision, &selected, &observed)
	if err != nil {
		return fail(err)
	}
	if knowledge != m.Knowledge || revision != m.Revision || selected < 1 || observed < selected || m.Recorded < observed {
		return fail(errErasureBasisSource)
	}
	var payload string
	if err = tx.QueryRowContext(ctx, `SELECT payload FROM usage_outcomes WHERE observation_id=?`, id).Scan(&payload); err != nil {
		return fail(err)
	}
	var sealCount int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_usage_outcome_redactions WHERE copy_kind='observation' AND copy_id=? AND copy_revision=1`, id).Scan(&sealCount); err != nil {
		return fail(err)
	}
	if sealCount == 0 {
		var out domain.UsageOutcomeReceipt
		if knowledgeHash([]byte(payload)) != m.PayloadHash || selectionEventDecode(payload, &out) != nil {
			return fail(errErasureBasisSource)
		}
		if _, e := domain.NormalizeUsageOutcome(out.UsageOutcome); e != nil {
			return fail(errErasureBasisSource)
		}
		if out.Actor != m.Principal || out.CommandID != m.Command || out.EvidenceID != m.Event || out.OutputID != m.Output || out.KnowledgeID != m.Knowledge || int64(out.Revision) != m.Revision || out.RecordedAt.UnixMicro() != m.Recorded {
			return fail(errErasureBasisSource)
		}
		m.State = "present"
		return m, deps, nil, nil
	}
	if sealCount != 1 {
		return fail(errErasureBasisSource)
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(receipt_id)+length(object_kind)+length(object_id)+length(copy_kind)+length(copy_id)+length(marker)),0) FROM erasure_usage_outcome_redactions WHERE copy_kind='observation' AND copy_id=? AND copy_revision=1`, 256, id); err != nil {
		return fail(err)
	}
	var seal erasureBasisUsageRedaction
	var marker, binding string
	var recorded int64
	err = tx.QueryRowContext(ctx, `SELECT m.receipt_id,m.object_kind,m.object_id,m.object_revision,m.copy_kind,m.copy_id,m.copy_revision,m.payload_bytes,m.redacted_at,m.marker,r.sequence,r.recorded_at,o.binding_hash FROM erasure_usage_outcome_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision WHERE m.copy_kind='observation' AND m.copy_id=? AND m.copy_revision=1`, id).Scan(&seal.Receipt, &seal.ObjectKind, &seal.ID, &seal.Revision, &seal.CopyKind, &seal.CopyID, &seal.CopyRevision, &seal.Bytes, &seal.At, &marker, &seal.Sequence, &recorded, &binding)
	if err != nil {
		return fail(err)
	}
	b := erasureUsageOutcomeBinding{m.ID, m.Principal, m.Command, m.Event, m.Output, m.Knowledge, m.Revision, m.Fingerprint, m.PayloadHash, m.Count, m.DependencyHash, m.Recorded}
	raw, _ := json.Marshal(struct {
		Object  erasureObjectKey `json:"object"`
		Binding any              `json:"binding"`
	}{erasureObjectKey{"usage_outcome", id, 1}, b})
	expected := `{"type":"quipu.erasure-redaction/1","receipt_id":"` + seal.Receipt + `"}`
	if domain.ValidateID(seal.Receipt) != nil || seal.ObjectKind != "usage_outcome" || seal.ID != id || seal.Revision != 1 || seal.CopyKind != "observation" || seal.CopyID != id || seal.CopyRevision != 1 || seal.Bytes < 1 || seal.Bytes > 24576 || seal.At < recorded || recorded < 1 || seal.Sequence < 1 || marker != expected || payload != marker || binding != knowledgeHash(raw) {
		return fail(errErasureBasisSource)
	}
	m.State = "receipt_redacted"
	return m, deps, &seal, nil
}

// Exact retained version existence is preserved as an edge. Its complete typed
// capture is independently required by the eventual publisher/verifier.
func erasureBasisUsageDependency(ctx context.Context, tx erasureBasisReader, d erasureObjectKey) (erasureBasisSourceRelation, error) {
	var zero erasureBasisSourceRelation
	if domain.ValidateID(d.ID) != nil || d.Revision < 1 || d.Revision > domain.MaxKnowledgeRevisions {
		return zero, errErasureBasisSource
	}
	family, query := "", ""
	parts := []any{d.ID}
	switch d.Kind {
	case "evidence":
		family = "evidence_records"
		query = `SELECT count(*) FROM evidence_records WHERE evidence_id=? AND evidence_version=1`
		if d.Revision != 1 {
			return zero, errErasureBasisSource
		}
	case "selection_event":
		family = "selection_events"
		query = `SELECT count(*) FROM selection_events WHERE evidence_id=?`
		if d.Revision != 1 {
			return zero, errErasureBasisSource
		}
	case "selection":
		family = "knowledge_selections"
		query = `SELECT count(*) FROM knowledge_selections WHERE output_id=?`
		if d.Revision != 1 {
			return zero, errErasureBasisSource
		}
	case "assertion":
		family = "assertion_versions"
		query = `SELECT count(*) FROM assertion_versions WHERE assertion_id=? AND version=?`
		parts = append(parts, d.Revision)
	case "knowledge":
		family = "knowledge_versions"
		query = `SELECT count(*) FROM knowledge_versions WHERE knowledge_id=? AND revision=?`
		parts = append(parts, d.Revision)
	default:
		return zero, errErasureBasisSource
	}
	var count int
	if err := tx.QueryRowContext(ctx, query, parts...).Scan(&count); err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, errErasureBasisSource
	}
	return erasureBasisRelation(ctx, "dependency", family, d.Revision, parts...)
}

type erasureBasisSoloMetadata struct {
	ID            string `json:"payload_id"`
	Core          string `json:"core_id"`
	Principal     string `json:"principal"`
	Project       string `json:"project_scope"`
	Epoch         int64  `json:"policy_epoch"`
	State         string `json:"payload_state"`
	Digest        string `json:"content_digest"`
	At            int64  `json:"admitted_at"`
	Count         int    `json:"source_count"`
	SourcesDigest string `json:"sources_digest"`
}
type erasureBasisSoloRedaction struct {
	Payload  string `json:"payload_id"`
	Receipt  string `json:"receipt_id"`
	Kind     string `json:"object_kind"`
	Revision int64  `json:"object_revision"`
	Digest   string `json:"original_digest"`
	At       int64  `json:"redacted_at"`
	Sequence int64  `json:"receipt_sequence"`
}

func erasureBasisSoloTarget(ctx context.Context, tx erasureBasisReader, id string) (domain.SoloTarget, error) {
	var t domain.SoloTarget
	if domain.ValidateSoloID(id) != nil {
		return t, errErasureBasisSource
	}
	if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(target_kind)+coalesce(length(target_id),0)+coalesce(length(CAST(project_scope AS BLOB)),0)+coalesce(length(state_kind),0)+coalesce(length(CAST(entity_id AS BLOB)),0)),0) FROM solo_targets WHERE target_ref_id=?`, domain.SoloOperationsMaxBytes, id); e != nil {
		return t, e
	}
	var target, project, kind, entity sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT target_kind,target_id,project_scope,state_kind,entity_id FROM solo_targets WHERE target_ref_id=?`, id).Scan(&t.Kind, &target, &project, &kind, &entity)
	if err != nil {
		return t, err
	}
	if (t.Kind == "state" && (target.Valid || !project.Valid || !kind.Valid || !entity.Valid)) || (t.Kind != "state" && (!target.Valid || project.Valid || kind.Valid || entity.Valid)) {
		return t, errErasureBasisSource
	}
	t.ID, t.ProjectScope, t.StateKind, t.EntityID = target.String, project.String, kind.String, entity.String
	if t.Validate() != nil {
		return t, errErasureBasisSource
	}
	return t, nil
}

func erasureBasisSoloRead(ctx context.Context, tx erasureBasisReader, id string) (soloPayload, []soloRetainedSource, error) {
	var zero soloPayload
	if domain.ValidateSoloID(id) != nil {
		return zero, nil, errErasureBasisSource
	}
	if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(core_id)+length(CAST(principal AS BLOB))+length(CAST(project_scope AS BLOB))+length(payload_state)+length(content_digest)),0) FROM solo_payloads WHERE payload_id=?`, domain.SoloOperationsMaxBytes, id); e != nil {
		return zero, nil, e
	}
	if e := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(sources_digest)),0) FROM solo_payload_seals WHERE payload_id=?`, 64, id); e != nil {
		return zero, nil, e
	}
	var count, size, contentBytes int
	var nullContent bool
	err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM solo_payload_sources WHERE payload_id=p.payload_id),(SELECT coalesce(max(length(s.target_ref_id)+length(s.role)+length(t.target_kind)+coalesce(length(t.target_id),0)+coalesce(length(CAST(t.project_scope AS BLOB)),0)+coalesce(length(t.state_kind),0)+coalesce(length(CAST(t.entity_id AS BLOB)),0)),0) FROM solo_payload_sources s LEFT JOIN solo_targets t ON t.target_ref_id=s.target_ref_id WHERE s.payload_id=p.payload_id),coalesce(length(CAST(p.content AS BLOB)),0),p.content IS NULL FROM solo_payloads p WHERE p.payload_id=?`, id).Scan(&count, &size, &contentBytes, &nullContent)
	if err != nil {
		return zero, nil, err
	}
	if count > 256 || size > domain.SoloOperationsMaxBytes || contentBytes > domain.SoloOperationsMaxBytes {
		return zero, nil, errErasureBasisSource
	}
	var redactionCount, redactionSize int
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(payload_id)+length(receipt_id)+length(object_kind)+length(original_digest)),0) FROM solo_payload_redactions WHERE payload_id=?`, id).Scan(&redactionCount, &redactionSize); err != nil {
		return zero, nil, err
	}
	if redactionCount > 1 || redactionSize > 160 {
		return zero, nil, errErasureBasisSource
	}
	p, sources, err := erasureBasisReaderSoloPayloadMetadata(ctx, tx, id)
	if err != nil {
		return zero, nil, err
	}
	if !strings.HasPrefix(p.Project, "project:") || len(p.Project) <= 8 || len(p.Principal) > 512 {
		return zero, nil, errErasureBasisSource
	}
	for _, s := range sources {
		t, e := erasureBasisSoloTarget(ctx, tx, s.TargetRefID)
		if e != nil {
			return zero, nil, e
		}
		if t != s.Target {
			return zero, nil, errErasureBasisSource
		}
		if _, e = erasureBasisSoloHistorical(ctx, tx, s); e != nil {
			return zero, nil, e
		}
	}
	if p.State == "receipt_redacted" {
		if !nullContent || redactionCount != 1 {
			return zero, nil, errErasureBasisSource
		}
		var valid bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payload_redactions WHERE payload_id=? AND object_kind='solo_payload' AND object_revision=1 AND original_digest=? AND redacted_at>=?)`, id, p.Digest, p.At).Scan(&valid); err != nil {
			return zero, nil, err
		}
		if !valid {
			return zero, nil, errErasureBasisSource
		}
		return p, sources, nil
	}
	if redactionCount != 0 {
		return zero, nil, errErasureBasisSource
	}
	if nullContent || contentBytes < 1 {
		return zero, nil, errErasureBasisSource
	}
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT content FROM solo_payloads WHERE payload_id=?`, id).Scan(&raw); err != nil {
		return zero, nil, err
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if json.Unmarshal([]byte(raw), &envelope) != nil || envelope.Version != "solo-payload/v1" || len(envelope.Value) == 0 || envelope.Sources == nil {
		return zero, nil, errErasureBasisSource
	}
	canonical, e := json.Marshal(envelope)
	if e != nil || !bytes.Equal(canonical, []byte(raw)) || soloDigest(canonical) != p.Digest || len(envelope.Sources) != len(sources) {
		return zero, nil, errErasureBasisSource
	}
	for i, s := range sources {
		if s.soloPayloadSource != envelope.Sources[i] {
			return zero, nil, errErasureBasisSource
		}
	}
	p.Content = []byte(raw)
	return p, sources, nil
}

func erasureBasisSoloHistorical(ctx context.Context, tx erasureBasisReader, s soloRetainedSource) (erasureBasisSourceRelation, error) {
	var zero erasureBasisSourceRelation
	if s.Revision < 1 || s.Target.Validate() != nil {
		return zero, errErasureBasisSource
	}
	t := s.Target
	family, query := "", ""
	args := []any{t.ID, s.Revision}
	parts := args
	switch t.Kind {
	case "atom", "relation":
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(id AS BLOB))),0) FROM events WHERE atom_id=? AND atom_revision=?`, 36, args...); err != nil {
			return zero, err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE atom_id=? AND atom_revision=?`, args...).Scan(&count); err != nil {
			return zero, err
		}
		if count != 1 {
			return zero, errErasureBasisSource
		}
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, args...).Scan(&id); err != nil {
			return zero, err
		}
		if domain.ValidateID(id) != nil {
			return zero, errErasureBasisSource
		}
		return erasureBasisRelation(ctx, "historical_source", "events", s.Revision, id)
	case "assertion":
		family = "assertion_versions"
		query = `SELECT count(*) FROM assertion_versions WHERE assertion_id=? AND version=?`
	case "knowledge":
		family = "knowledge_versions"
		query = `SELECT count(*) FROM knowledge_versions WHERE knowledge_id=? AND revision=?`
	case "working_context":
		family = "working_context_versions"
		query = `SELECT count(*) FROM working_context_versions WHERE context_id=? AND revision=?`
	case "procedure":
		family = "procedure_versions"
		query = `SELECT count(*) FROM procedure_versions WHERE candidate_id=? AND revision=?`
	case "state":
		args = []any{t.ProjectScope, t.StateKind, t.EntityID, s.Revision}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, args...).Scan(&count); err != nil {
			return zero, err
		}
		if count != 1 {
			return zero, errErasureBasisSource
		}
		var sequence int64
		if err := tx.QueryRowContext(ctx, `SELECT sequence FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, args...).Scan(&sequence); err != nil {
			return zero, err
		}
		if sequence < 1 {
			return zero, errErasureBasisSource
		}
		return erasureBasisRelation(ctx, "historical_source", "state_effects", s.Revision, sequence)
	default:
		return zero, errErasureBasisSource
	}
	var count int
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, errErasureBasisSource
	}
	return erasureBasisRelation(ctx, "historical_source", family, s.Revision, parts...)
}

// An origin is joined to its immutable admission, not the current session phase
// or grant head. Payloads used for labels/results need not have an origin.
func erasureBasisSoloOrigins(ctx context.Context, tx erasureBasisReader, p soloPayload) ([]erasureBasisSourceRelation, error) {
	relations := []erasureBasisSourceRelation{}
	var count, size int
	err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(a.admission_id)+length(a.session_id)+length(a.origin_kind)+length(a.origin_id)+coalesce(length(a.grant_id),0)+length(CAST(a.source_scope AS BLOB))+length(a.consumers_digest)+length(s.core_id)+length(CAST(s.principal AS BLOB))+length(CAST(s.project_scope AS BLOB))+length(s.binding_kind)+length(s.binding_id)),0) FROM solo_session_admissions a LEFT JOIN solo_sessions s ON s.session_id=a.session_id WHERE a.origin_payload_id=?`, p.ID).Scan(&count, &size)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return relations, nil
	}
	if count != 1 || size > domain.SoloOperationsMaxBytes {
		return nil, errErasureBasisSource
	}
	var admission, session, originKind, origin, scope, digest, core, principal, project, bindingKind, binding string
	var epoch, at, ordinal int64
	var grant sql.NullString
	var grantRevision sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT a.admission_id,a.session_id,a.ordinal,a.origin_kind,a.origin_id,a.grant_id,a.grant_revision,a.policy_epoch,a.source_scope,a.admitted_at,a.consumers_digest,s.core_id,s.principal,s.project_scope,s.binding_kind,s.binding_id FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id AND s.created_at<=a.admitted_at WHERE a.origin_payload_id=?`, p.ID).Scan(&admission, &session, &ordinal, &originKind, &origin, &grant, &grantRevision, &epoch, &scope, &at, &digest, &core, &principal, &project, &bindingKind, &binding)
	if err != nil {
		return nil, err
	}
	if domain.ValidateSoloID(admission) != nil || domain.ValidateSoloID(session) != nil || domain.ValidateSoloID(origin) != nil || ordinal < 1 || at != p.At || epoch != p.Epoch || scope != p.Project || core != p.Core || principal != p.Principal || project != p.Project || !validSHA256(digest) || grant.Valid != grantRevision.Valid {
		return nil, errErasureBasisSource
	}
	var sealed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_admission_seals z WHERE z.admission_id=? AND z.consumers_digest=? AND z.root_consumer_count=(SELECT count(*) FROM solo_session_consumers WHERE admission_id=z.admission_id AND parent_consumer IS NULL))`, admission, digest).Scan(&sealed)
	if err != nil {
		return nil, err
	}
	if !sealed {
		return nil, errErasureBasisSource
	}
	add := func(predicate, family string, revision int64, parts ...any) error {
		r, e := erasureBasisRelation(ctx, predicate, family, revision, parts...)
		if e == nil {
			relations = append(relations, r)
		}
		return e
	}
	if err = add("origin_admission", "solo_session_admissions", 0, admission); err != nil {
		return nil, err
	}
	if err = add("origin_session", "solo_sessions", 0, session); err != nil {
		return nil, err
	}
	switch originKind {
	case "intake":
		if p.SourceCount != 0 {
			return nil, errErasureBasisSource
		}
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(source_namespace AS BLOB))+length(CAST(fingerprint AS BLOB))),0) FROM intake_events WHERE receipt_id=?`, 192, origin); err != nil {
			return nil, err
		}
		var source, fingerprint string
		var observed int64
		err = tx.QueryRowContext(ctx, `SELECT source_namespace,fingerprint,observed_at FROM intake_events WHERE receipt_id=?`, origin).Scan(&source, &fingerprint, &observed)
		if err != nil {
			return nil, err
		}
		if !validSHA256(fingerprint) || observed != at {
			return nil, errErasureBasisSource
		}
		roots, expected, e := soloIntakeRoots(origin, fingerprint)
		if e != nil || expected != digest {
			return nil, errErasureBasisSource
		}
		for _, root := range roots {
			var found bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumers WHERE admission_id=? AND consumer=? AND parent_consumer IS NULL AND work_digest=?)`, admission, root.Consumer, root.Digest).Scan(&found); err != nil {
				return nil, err
			}
			if !found {
				return nil, errErasureBasisSource
			}
		}
		if p.State == "present" {
			var v soloIntakeOrigin
			if !soloIntegrityPendingValue(p, &v) || v.Kind != "intake" || v.ReceiptID != origin || v.Source != source || v.Fingerprint != fingerprint {
				return nil, errErasureBasisSource
			}
		}
		if err == nil {
			err = add("origin", "intake_events", 1, origin)
		}
	case "direct":
		// Native direct writers use event IDs, assertion original IDs, or
		// supersession command IDs. Their typed origin is retained in the
		// admission relation; it is not universally a solo_commands key.
		if p.State == "present" {
			var v struct {
				Kind   string          `json:"kind"`
				Origin string          `json:"origin_id"`
				Act    json.RawMessage `json:"act"`
			}
			if !soloIntegrityPendingValue(p, &v) || v.Kind != "direct" || v.Origin != origin || len(v.Act) == 0 || string(v.Act) == "null" {
				return nil, errErasureBasisSource
			}
		}
		raw, _ := json.Marshal([]string{"solo-direct-work/v1", origin, p.Digest, "direct"})
		work := soloDigest(raw)
		roots, _ := json.Marshal([]soloConsumerRoot{{Consumer: "direct", Digest: work}})
		if soloDigest(roots) != digest {
			return nil, errErasureBasisSource
		}
		var found bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumers WHERE admission_id=? AND consumer='direct' AND parent_consumer IS NULL AND work_digest=?)`, admission, work).Scan(&found)
		if err == nil && !found {
			err = errErasureBasisSource
		}
	default:
		err = errErasureBasisSource
	}
	if err != nil {
		return nil, err
	}
	if bindingKind == "local" {
		if grant.Valid {
			return nil, errErasureBasisSource
		}
		return relations, nil
	}
	if bindingKind != "client" || !grant.Valid || grantRevision.Int64 != 1 || domain.ValidateSoloID(grant.String) != nil {
		return nil, errErasureBasisSource
	}
	if originKind == "intake" {
		var attributed bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_attribution WHERE receipt_id=? AND grant_id=? AND grant_revision=? AND client_id=? AND owner_principal=? AND project_scope=? AND admitted_at=?)`, origin, grant.String, grantRevision.Int64, binding, principal, project, at).Scan(&attributed); err != nil {
			return nil, err
		}
		if !attributed {
			return nil, errErasureBasisSource
		}
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_grants g JOIN client_grant_events e ON e.grant_id=g.grant_id AND e.revision=? WHERE g.grant_id=? AND g.owner_principal=? AND g.client_id=? AND g.project_scope=? AND g.policy_epoch=? AND e.kind='issued' AND e.actor=g.owner_principal AND e.occurred_at=g.issued_at AND ?>=g.issued_at AND ?<g.valid_until)`, grantRevision.Int64, grant.String, p.Principal, binding, p.Project, p.Epoch, at, at).Scan(&valid)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, errErasureBasisSource
	}
	if err = add("origin_grant", "client_grant_events", grantRevision.Int64, grant.String, grantRevision.Int64); err != nil {
		return nil, err
	}
	return relations, nil
}

func captureErasureBasisUsageSolo(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisUsageSoloUsing(ctx, reader, family, nativeKey)
}
