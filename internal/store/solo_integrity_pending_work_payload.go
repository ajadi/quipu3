package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A redacted payload proves the retained digest and closure, never a body read.
// This worker has only the immutable artifact connection; live heads and grants
// cannot rewrite the historical receipt being checked here.
func soloIntegrityPendingPayload(ctx context.Context, conn *sql.Conn, id string) (soloPayload, []soloPayloadSource, bool, error) {
	var p soloPayload
	var row, size, count int64
	var content sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT p.rowid,coalesce(length(CAST(content AS BLOB)),0),(SELECT count(*) FROM solo_payload_sources x WHERE x.payload_id=p.payload_id) FROM solo_payloads p WHERE payload_id=?`, id).Scan(&row, &size, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil, false, nil
	}
	if err != nil || row <= 0 || size > 65536 || count < 0 || count > 256 {
		return p, nil, false, err
	}
	ok, err := soloIntegrityPendingRowBounds(ctx, conn, "solo_payloads", row)
	if err != nil || !ok {
		return p, nil, false, err
	}
	ok, err = soloIntegrityPendingParent(ctx, conn, "solo_payload_seals", "payload_id", id)
	if err != nil || !ok {
		return p, nil, false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT p.payload_id,p.core_id,p.principal,p.project_scope,p.policy_epoch,p.payload_state,p.content,p.content_digest,p.admitted_at,z.source_count,z.sources_digest FROM solo_payloads p LEFT JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=?`, id).Scan(&p.ID, &p.Core, &p.Principal, &p.Project, &p.Epoch, &p.State, &content, &p.Digest, &p.At, &p.SourceCount, &p.SourcesDigest)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return p, nil, false, nil
		}
		return p, nil, false, err
	}
	if domain.ValidateSoloID(p.ID) != nil || !scopepolicy.Text(p.Principal) || len(p.Principal) > 512 || !scopepolicy.ScopeID(p.Project) || !strings.HasPrefix(p.Project, "project:") || len(p.Project) <= 8 || p.Epoch <= 0 || p.At <= 0 || !soloIntegrityPendingHash(p.Digest) || !soloIntegrityPendingHash(p.SourcesDigest) || int64(p.SourceCount) != count {
		return p, nil, false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM core_metadata WHERE core_id=?`, p.Core)
	if err != nil || !ok {
		return p, nil, false, err
	}
	sources, ok, err := soloIntegrityPendingSources(ctx, conn, `SELECT target_ref_id,revision,role FROM solo_payload_sources WHERE payload_id=? ORDER BY target_ref_id,revision,role LIMIT 257`, 256, id)
	if err != nil || !ok {
		return p, nil, false, err
	}
	raw, _ := json.Marshal(sources)
	if soloDigest(raw) != p.SourcesDigest {
		return p, nil, false, nil
	}
	if p.State == "receipt_redacted" {
		if content.Valid {
			return p, nil, false, nil
		}
		ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_payload_redactions d JOIN erasure_objects o ON o.receipt_id=d.receipt_id AND o.object_kind=d.object_kind AND o.object_id=d.payload_id AND o.object_revision=d.object_revision JOIN erasure_receipts r ON r.receipt_id=d.receipt_id WHERE d.payload_id=? AND d.object_kind='solo_payload' AND d.object_revision=1 AND d.original_digest=? AND o.binding_hash=d.original_digest AND r.core_id=? AND r.policy_epoch>=? AND d.redacted_at>=?`, id, p.Digest, p.Core, p.Epoch, p.At)
		return p, sources, ok, err
	}
	if p.State != "present" || !content.Valid {
		return p, nil, false, nil
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	p.Content = []byte(content.String)
	if soloDigest(p.Content) != p.Digest || json.Unmarshal(p.Content, &envelope) != nil || envelope.Version != "solo-payload/v1" || len(envelope.Value) == 0 || envelope.Sources == nil || !reflect.DeepEqual(envelope.Sources, sources) {
		return p, nil, false, nil
	}
	canonical, _ := json.Marshal(envelope)
	if !bytes.Equal(canonical, p.Content) {
		return p, nil, false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_payload_redactions WHERE payload_id=?`, id)
	return p, sources, !ok, err
}

func soloIntegrityPendingSources(ctx context.Context, conn *sql.Conn, query string, limit int, args ...any) ([]soloPayloadSource, bool, error) {
	var count int
	var bounded bool
	err := conn.QueryRowContext(ctx, `SELECT count(*),coalesce(min(length(CAST(target_ref_id AS BLOB))=36 AND length(CAST(role AS BLOB))<=7),1) FROM (`+query+`)`, args...).Scan(&count, &bounded)
	if err != nil || !bounded || count > limit {
		return nil, false, err
	}
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	sources := []soloPayloadSource{}
	for rows.Next() {
		var source soloPayloadSource
		if err = rows.Scan(&source.TargetRefID, &source.Revision, &source.Role); err != nil {
			rows.Close()
			return nil, false, err
		}
		if len(sources) >= limit || domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision <= 0 || (source.Role != "privacy" && source.Role != "support") || (len(sources) > 0 && compareSoloPayloadSource(sources[len(sources)-1], source) >= 0) {
			rows.Close()
			return nil, false, nil
		}
		sources = append(sources, source)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	for _, source := range sources {
		ok, e := soloIntegrityPendingSourceRevision(ctx, conn, source)
		if e != nil || !ok {
			return nil, false, e
		}
	}
	return sources, true, nil
}

// Immutable revision identity survives a later valid head and payload erasure.
// This is a metadata closure check; canonical family scans prove those records.
func soloIntegrityPendingSourceRevision(ctx context.Context, conn *sql.Conn, source soloPayloadSource) (bool, error) {
	ok, err := soloIntegrityPendingTarget(ctx, conn, source.TargetRefID)
	if err != nil || !ok {
		return false, err
	}
	var t domain.SoloTarget
	err = conn.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, source.TargetRefID).Scan(&t.Kind, &t.ID, &t.ProjectScope, &t.StateKind, &t.EntityID)
	if err != nil {
		return false, err
	}
	var query string
	args := []any{t.ID, source.Revision}
	switch t.Kind {
	case "atom", "relation":
		query = `SELECT 1 WHERE (SELECT count(*) FROM events WHERE atom_id=? AND atom_revision=? AND payload_version=1)=1`
	case "assertion":
		query = `SELECT 1 FROM assertion_versions WHERE assertion_id=? AND version=?`
	case "knowledge":
		query = `SELECT 1 FROM knowledge_versions WHERE knowledge_id=? AND revision=?`
	case "working_context":
		query = `SELECT 1 FROM working_context_versions WHERE context_id=? AND revision=?`
	case "procedure":
		query = `SELECT 1 FROM procedure_versions WHERE candidate_id=? AND revision=?`
	case "state":
		query = `SELECT 1 WHERE (SELECT count(*) FROM state_effects f JOIN intake_events e ON e.receipt_id=f.receipt_id AND e.fingerprint=f.fingerprint AND e.rowid=f.sequence WHERE f.project_scope=? AND f.kind=? AND f.entity_id=? AND f.revision=? AND f.outcome='accepted')=1`
		args = []any{t.ProjectScope, t.StateKind, t.EntityID, source.Revision}
	default:
		return false, nil
	}
	return soloIntegrityPendingExists(ctx, conn, query, args...)
}

func soloIntegrityPendingTarget(ctx context.Context, conn *sql.Conn, id string) (bool, error) {
	var t domain.SoloTarget
	var row int64
	err := conn.QueryRowContext(ctx, `SELECT rowid FROM solo_targets WHERE target_ref_id=?`, id).Scan(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ok, err := soloIntegrityPendingRowBounds(ctx, conn, "solo_targets", row)
	if err != nil || !ok {
		return false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, id).Scan(&t.Kind, &t.ID, &t.ProjectScope, &t.StateKind, &t.EntityID)
	return row > 0 && domain.ValidateSoloID(id) == nil && t.Validate() == nil, err
}

func soloIntegrityPendingHash(v string) bool {
	if len(v) != 64 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
