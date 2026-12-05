package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"slices"
)

// Queue validation reads the immutable artifact. An expired execution lease or
// a newer source head does not rewrite the retained request's identity.
func soloIntegrityPendingMaintenance(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var bounded bool
	err := conn.QueryRowContext(ctx, `SELECT
 length(CAST(principal AS BLOB)) BETWEEN 1 AND 256
 AND length(CAST(selector AS BLOB))<=2048
 AND length(CAST(scopes AS BLOB))<=2048
 AND length(CAST(sources AS BLOB))<=4096
 AND length(CAST(handler AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(idempotency_key AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(dependency_token AS BLOB))<=1024
 AND length(CAST(input AS BLOB)) BETWEEN 2 AND 32768
 AND (result IS NULL OR length(CAST(result AS BLOB))<=32768)
 AND length(job_id)=36 AND length(fingerprint)=64
 AND (lease_token IS NULL OR length(lease_token)=36)
 AND (terminal_code IS NULL OR length(terminal_code)<=32)
 FROM maintenance_jobs WHERE rowid=?`, row).Scan(&bounded)
	if err != nil || !bounded {
		return false, err
	}
	j, err := scanMaintenance(conn.QueryRowContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE rowid=?`, row))
	if err != nil {
		return false, err
	}
	r, err := j.request()
	if err != nil {
		return false, nil
	}
	canonical, encoded, err := canonicalMaintenance(r)
	if err != nil {
		return false, nil
	}
	identity := maintenanceFingerprint(encoded) == j.Fingerprint && maintenanceCharge(j.Principal, canonical) == j.Accounted
	var sealed bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_operational_redactions WHERE copy_kind='maintenance_job' AND copy_id=?)`, j.ID).Scan(&sealed); err != nil {
		return false, err
	}
	if sealed {
		identity, err = soloIntegrityPendingMaintenanceRedaction(ctx, conn, j, maintenanceCharge(j.Principal, canonical)-len(canonical.Input))
		if err != nil {
			return false, err
		}
	}
	valid := row > 0 && domain.ValidateID(j.ID) == nil && scopepolicy.Text(j.Principal) &&
		validSHA256(j.Fingerprint) && identity &&
		maintenanceJSON(canonical.Selector) == j.Selector && maintenanceJSON(canonical.Scopes) == j.Scopes &&
		maintenanceJSON(canonical.Sources) == j.Sources && (sealed || string(canonical.Input) == j.Input) &&
		j.Created > 0 &&
		j.Eligible >= j.Created && j.Attempts >= 0 && j.Attempts <= 5
	switch j.State {
	case "pending":
		valid = valid && !j.LeaseUntil.Valid && !j.LeaseToken.Valid && !j.Finished.Valid && !j.Result.Valid && !j.TerminalCode.Valid
	case "running":
		valid = valid && j.Attempts > 0 && j.LeaseUntil.Valid && j.LeaseUntil.Int64 > j.Created &&
			j.LeaseToken.Valid && domain.ValidateID(j.LeaseToken.String) == nil && !j.Finished.Valid && !j.Result.Valid && !j.TerminalCode.Valid
	case "succeeded":
		valid = valid && j.Attempts > 0 && !j.LeaseUntil.Valid && !j.LeaseToken.Valid &&
			j.Finished.Valid && j.Finished.Int64 >= j.Created && j.Result.Valid && json.Valid([]byte(j.Result.String)) && !j.TerminalCode.Valid
	case "cancelled", "failed":
		valid = valid && !j.LeaseUntil.Valid && !j.LeaseToken.Valid && j.Finished.Valid &&
			j.Finished.Int64 >= j.Created && !j.Result.Valid && j.TerminalCode.Valid &&
			slices.Contains([]string{"cancelled", "stale", "retry_exhausted", "handler_failed"}, j.TerminalCode.String)
	default:
		valid = false
	}
	return valid, nil
}

// GC destroys the original request body, but retains its accounting and the
// immutable operationalJob binding. This proof never treats the marker as a
// replacement request or consults a live authority/session.
func soloIntegrityPendingMaintenanceRedaction(ctx context.Context, conn *sql.Conn, j maintenanceRow, metadataCharge int) (bool, error) {
	originalInput := j.Accounted - metadataCharge
	if originalInput < 2 || originalInput > maintenance.MaxInputBytes {
		return false, nil
	}
	binding := struct {
		Principal, Selector, Memberships, Handler, Command, Fingerprint, Sources, Token string
		Version, Priority, Created                                                      int64
	}{j.Principal, j.Selector, j.Scopes, j.Handler, j.Key, j.Fingerprint, j.Sources, j.Token, int64(j.Version), int64(j.Priority), j.Created}
	raw, err := json.Marshal(struct {
		Object  erasureObjectKey `json:"object"`
		Binding any              `json:"binding"`
	}{erasureObjectKey{"maintenance_job", j.ID, 1}, binding})
	if err != nil {
		return false, err
	}
	var valid bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM erasure_operational_redactions d
 JOIN erasure_objects o ON o.receipt_id=d.receipt_id AND o.object_kind=d.object_kind AND o.object_id=d.object_id AND o.object_revision=d.object_revision
 JOIN erasure_receipts r ON r.receipt_id=d.receipt_id
 JOIN core_metadata core ON core.singleton=1 AND core.core_id=r.core_id
 JOIN erasure_operational_copies c ON c.receipt_id=d.receipt_id AND c.object_kind=d.object_kind AND c.object_id=d.object_id AND c.object_revision=d.object_revision
 AND c.copy_kind=d.copy_kind AND c.copy_id=d.copy_id AND c.copy_revision=d.copy_revision
 WHERE d.copy_kind='maintenance_job' AND d.copy_id=? AND d.copy_revision=1
 AND d.object_kind=d.copy_kind AND d.object_id=d.copy_id AND d.object_revision=d.copy_revision
 AND o.binding_hash=? AND r.version=1 AND r.policy_id='explicit-erasure-v1' AND r.policy_version=1
 AND r.sequence>0 AND r.policy_epoch>0 AND r.recorded_at>0 AND d.redacted_at>=r.recorded_at
 AND length(r.receipt_id)=36 AND length(r.command_id)=36 AND length(core.core_id)=36
 AND length(CAST(r.principal AS BLOB)) BETWEEN 1 AND 256
 AND length(r.command_fingerprint)=64 AND r.command_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND length(r.closure_fingerprint)=64 AND r.closure_fingerprint NOT GLOB '*[^0-9a-f]*'
 AND r.target_count BETWEEN 1 AND 32 AND r.object_count BETWEEN 1 AND 4096 AND r.edge_count BETWEEN 0 AND 16384
 AND d.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',r.receipt_id)
 AND ?=d.marker AND (? IS CASE WHEN ?='succeeded' THEN d.marker END)
 AND ((?='succeeded' AND d.payload_bytes BETWEEN ?+1 AND ?+32768)
 OR (?<>'succeeded' AND d.payload_bytes=?)))`, j.ID, knowledgeHash(raw), j.Input, j.Result, j.State,
		j.State, originalInput, originalInput, j.State, originalInput).Scan(&valid)
	return valid, err
}
