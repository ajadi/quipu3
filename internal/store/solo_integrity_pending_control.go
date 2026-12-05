package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
)

// These checks consume only the immutable artifact. A false result preserves
// pending_work; unsupported receipt grammars must not become a physical PASS.
func soloIntegrityPendingControlRow(ctx context.Context, conn *sql.Conn, table string, rowid int64) (bool, error) {
	if rowid <= 0 {
		return false, nil
	}
	ok, err := soloIntegrityPendingRowBounds(ctx, conn, table, rowid)
	if err != nil || !ok {
		return false, err
	}
	switch table {
	case "solo_compensation_receipts":
		ok, err = soloPendingCompensation(ctx, conn, rowid)
	case "solo_restore_dispositions":
		ok, err = soloPendingDisposition(ctx, conn, rowid)
	case "solo_historical_authority":
		ok, err = soloPendingHistoricalAuthority(ctx, conn, rowid)
	case "solo_support_barriers":
		ok, err = soloPendingBarrier(ctx, conn, rowid)
	case "solo_integrity_jobs":
		_, ok, err = soloPendingJob(ctx, conn, rowid, "")
	case "solo_integrity_steps":
		ok, err = soloPendingJobStep(ctx, conn, rowid)
	case "solo_previews":
		ok, err = soloPendingPreview(ctx, conn, rowid, "")
	case "solo_preview_effects", "solo_preview_seals":
		var id string
		err = conn.QueryRowContext(ctx, "SELECT preview_id FROM "+table+" WHERE rowid=?", rowid).Scan(&id)
		if err == nil {
			ok, err = soloPendingPreview(ctx, conn, 0, id)
		}
	default:
		// Compensation, barriers, disposition and authority images require their
		// own typed historical equations. FK existence alone is not that proof.
		return false, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

type soloPendingOwner struct {
	core, principal, project, binding, kind, operation, command string
	epoch, at                                                   int64
}

func soloPendingCommand(ctx context.Context, conn *sql.Conn, id string) (o soloPendingOwner, ok bool, err error) {
	o.command = id
	var bounded bool
	err = conn.QueryRowContext(ctx, `SELECT length(CAST(core_id AS BLOB))=36 AND length(CAST(principal AS BLOB)) BETWEEN 1 AND 512 AND length(CAST(project_scope AS BLOB)) BETWEEN 9 AND 512 AND length(CAST(binding_id AS BLOB)) BETWEEN 1 AND 512 AND length(CAST(operation AS BLOB))<=64 FROM solo_commands WHERE command_id=? AND rowid>0`, id).Scan(&bounded)
	if err != nil || !bounded {
		return o, false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT core_id,principal,project_scope,binding_id,binding_kind,operation,policy_epoch,admitted_at FROM solo_commands WHERE command_id=?`, id).Scan(&o.core, &o.principal, &o.project, &o.binding, &o.kind, &o.operation, &o.epoch, &o.at)
	if err != nil {
		return o, false, err
	}
	var core string
	err = conn.QueryRowContext(ctx, `SELECT core_id FROM core_metadata`).Scan(&core)
	return o, err == nil && core == o.core && o.epoch > 0 && o.at > 0 && (o.kind == "local" || o.kind == "client"), err
}

// The scalar query precedes every content read, including reads reached through
// a parent or predecessor. It also rejects missing/oversized source projections.
func soloPendingPayload(ctx context.Context, conn *sql.Conn, id string, o soloPendingOwner, value any) (bool, error) {
	p, _, ok, err := soloIntegrityPendingPayload(ctx, conn, id)
	if err != nil || !ok || p.State != "present" || p.Core != o.core || p.Principal != o.principal || p.Project != o.project || p.Epoch != o.epoch {
		return false, err
	}
	if p.At < o.at {
		if o.operation != "integrity.start" && o.operation != "integrity.step" {
			return false, nil
		}
		bound, e := soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_steps s JOIN solo_commands c USING(command_id) WHERE s.rowid>0 AND c.command_id=? AND c.principal=? AND c.binding_id=? AND c.operation=? AND c.admitted_at=? AND s.step=1 AND s.state='complete' AND s.policy_epoch=? AND s.occurred_at=c.admitted_at AND (s.result_payload_id=? OR EXISTS(SELECT 1 FROM solo_integrity_steps z WHERE z.command_id=c.command_id AND (z.range_payload_id=? OR z.findings_payload_id=?)))`, o.command, o.principal, o.binding, o.operation, o.at, o.epoch, id, id, id)
		if e != nil || !bound {
			return false, e
		}
	}
	return soloIntegrityPendingValue(p, value), nil
}

func soloPendingJob(ctx context.Context, conn *sql.Conn, rowid int64, id string) (w soloIntegrityJobWitness, ok bool, err error) {
	var command, artifact, sha, payload string
	var bytes, at int64
	var bounded bool
	err = conn.QueryRowContext(ctx, `SELECT length(CAST(job_id AS BLOB))=36 AND length(CAST(command_id AS BLOB))=36 AND length(CAST(artifact_id AS BLOB))=36 AND length(CAST(artifact_digest AS BLOB))=64 AND length(CAST(witness_payload_id AS BLOB))=36 FROM solo_integrity_jobs WHERE rowid>0 AND ((?=0 AND job_id=?) OR rowid=?)`, rowid, id, rowid).Scan(&bounded)
	if err != nil || !bounded {
		return w, false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT command_id,artifact_id,artifact_digest,artifact_bytes,witness_payload_id,created_at FROM solo_integrity_jobs WHERE (?=0 AND job_id=?) OR rowid=?`, rowid, id, rowid).Scan(&command, &artifact, &sha, &bytes, &payload, &at)
	if err != nil {
		return w, false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || o.kind != "local" || o.operation != "integrity.start" || at < o.at || bytes < 1 || bytes > erasureRestoreMaxBytes {
		return w, false, err
	}
	ok, err = soloPendingPayload(ctx, conn, payload, o, &w)
	if err != nil || !ok {
		return w, false, err
	}
	if !soloPendingWitnessValid(w, o) {
		return w, false, nil
	}
	return w, w.ArtifactID == artifact && w.Snapshot.SHA256 == sha && w.Snapshot.Bytes == bytes && w.Snapshot.CoreID == o.core && w.Snapshot.SchemaVersion >= 61 && w.Snapshot.SchemaVersion <= SchemaVersion && soloIntegrityHex(w.WitnessDigest) && soloIntegrityHex(sha) && w.Snapshot.Cursor == (SoloIntegrityScanCursor{Phase: "sqlite"}), nil
}

func soloPendingJobStep(ctx context.Context, conn *sql.Conn, rowid int64) (bool, error) {
	var job, command, hash, subsystem, rangeID, findingsID, state string
	var prior sql.NullString
	var step, at int64
	var count int
	err := conn.QueryRowContext(ctx, `SELECT job_id,step,command_id,previous_digest,step_digest,subsystem,range_payload_id,scanned_count,findings_payload_id,state,occurred_at FROM solo_integrity_steps WHERE rowid=?`, rowid).Scan(&job, &step, &command, &prior, &hash, &subsystem, &rangeID, &count, &findingsID, &state, &at)
	if err != nil {
		return false, err
	}
	w, ok, err := soloPendingJob(ctx, conn, 0, job)
	if err != nil || !ok {
		return false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || o.operation != "integrity.step" || o.kind != "local" || step < 1 || count < 0 || count > 64 || at < o.at {
		return false, err
	}
	var same bool
	err = conn.QueryRowContext(ctx, `SELECT c.core_id=? AND c.principal=? AND c.project_scope=? AND c.binding_kind=? AND c.binding_id=? AND ? >= j.created_at FROM solo_integrity_jobs j JOIN solo_commands c USING(command_id) WHERE j.job_id=?`, o.core, o.principal, o.project, o.kind, o.binding, o.at, job).Scan(&same)
	if err != nil || !same {
		return false, err
	}
	var p, previous soloIntegrityJobPage
	var findings []SoloIntegrityFinding
	if ok, err = soloPendingPayload(ctx, conn, rangeID, o, &p); err != nil || !ok {
		return false, err
	}
	if ok, err = soloPendingPayload(ctx, conn, findingsID, o, &findings); err != nil || !ok {
		return false, err
	}
	before := w.Snapshot.Cursor
	if step > 1 {
		var prevID, prevHash, prevCommand, prevState string
		var prevAt, prevRow int64
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_integrity_steps WHERE job_id=? AND step=? AND rowid>0`, job, step-1).Scan(&prevRow)
		if err != nil {
			return false, err
		}
		if ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_integrity_steps", prevRow); err != nil || !ok {
			return false, err
		}
		err = conn.QueryRowContext(ctx, `SELECT range_payload_id,step_digest,command_id,state,occurred_at FROM solo_integrity_steps WHERE job_id=? AND step=? AND rowid>0`, job, step-1).Scan(&prevID, &prevHash, &prevCommand, &prevState, &prevAt)
		if err != nil {
			return false, err
		}
		po, valid, e := soloPendingCommand(ctx, conn, prevCommand)
		if e != nil || !valid {
			return false, e
		}
		if ok, err = soloPendingPayload(ctx, conn, prevID, po, &previous); err != nil || !ok {
			return false, err
		}
		if !prior.Valid || prior.String != prevHash || prevState != "incomplete" || previous.Next == nil || previous.Step != step-1 || previous.JobID != job || at < prevAt {
			return false, nil
		}
		before = *previous.Next
	} else if prior.Valid {
		return false, nil
	}
	raw, _ := json.Marshal(soloIntegrityPageRow(job, step, command, prior, subsystem, rangeID, count, findingsID, state, at))
	if hash != soloDigest(raw) || p.JobID != job || p.CommandID != command || p.Step != step || p.WitnessDigest != w.WitnessDigest || p.Before != before || p.CheckedRows != count || p.State != state || !reflect.DeepEqual(p.Findings, findings) || soloIntegritySubsystem(before.Phase) != subsystem || soloIntegrityValidateRetainedPage(before, p) != nil || soloIntegrityCoverageTransitionMode(previous, p, true) != nil {
		return false, nil
	}
	return true, nil
}

// The v2 receipt is checked against retained ownership, never current policy.
func soloPendingWitnessValid(w soloIntegrityJobWitness, o soloPendingOwner) bool {
	if w.Version == "solo-integrity-witness/v1" {
		return w.Resume == nil
	}
	z := w.Resume
	if w.Version != "solo-integrity-witness/v2" || z == nil || z.Owner != o.principal || z.Binding != o.binding || z.Kind != o.kind || z.Selector.CurrentProject != o.project || z.ConfigurationRevision < 1 || !soloIntegrityHex(z.ConfigurationDigest) || z.GrantHorizon.UnixMicro() <= o.at || len(z.Availability) != len(soloIntegrityResumeMarkers)+2 {
		return false
	}
	for i, n := range z.Availability {
		if n < 0 {
			return false
		}
		if i < len(soloIntegrityResumeMarkers) && (soloIntegrityResumeMarkers[i] == "state_retention_checkpoints" || soloIntegrityResumeMarkers[i] == "state_retention_views") && n != 0 {
			return false
		}
	}
	if z.Availability[len(z.Availability)-1] > z.Availability[len(z.Availability)-2] {
		return false
	}
	r := z.Receipt
	raw, e := json.Marshal(r)
	return e == nil && soloIntegritySnapshotReceiptVersionSupported(r.Version) && r.Core == o.core && r.Epoch == o.epoch && soloIntegrityHex(r.Schema) && soloIntegrityHex(r.Catalog) && soloIntegrityHex(r.UnusedInventory) && soloDigest(raw) == w.WitnessDigest && r.Snapshot.Bytes == w.Snapshot.Bytes && r.Snapshot.SHA256 == w.Snapshot.SHA256
}
