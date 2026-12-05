package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
)

func soloPendingPreview(ctx context.Context, conn *sql.Conn, rowid int64, id string) (bool, error) {
	if rowid == 0 {
		ok, err := soloIntegrityPendingParent(ctx, conn, "solo_previews", "preview_id", id)
		if err != nil || !ok {
			return false, err
		}
	} else {
		ok, err := soloIntegrityPendingRowBounds(ctx, conn, "solo_previews", rowid)
		if err != nil || !ok {
			return false, err
		}
	}
	var command, kind, selectorID, witnessID, witnessHash string
	var issued, expires int64
	err := conn.QueryRowContext(ctx, `SELECT preview_id,command_id,kind,selector_payload_id,witness_payload_id,witness_digest,issued_at,expires_at FROM solo_previews WHERE rowid>0 AND ((?=0 AND preview_id=?) OR rowid=?)`, rowid, id, rowid).Scan(&id, &command, &kind, &selectorID, &witnessID, &witnessHash, &issued, &expires)
	if err != nil {
		return false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || issued < o.at || expires <= issued || expires-issued > 300000000 {
		return false, err
	}
	var count, bytes int64
	var bad bool
	err = conn.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(CAST(json_extract(p.content,'$.value') AS BLOB))),0),coalesce(max(e.rowid<=0 OR e.ordinal<=0 OR p.payload_id IS NULL OR p.payload_state!='present' OR length(CAST(p.content AS BLOB))>65536),0) FROM solo_preview_effects e LEFT JOIN solo_payloads p USING(payload_id) WHERE e.preview_id=?`, id).Scan(&count, &bytes, &bad)
	if err != nil || bad || bytes+count+1 > 262144 {
		return false, err
	}
	if ok, err = soloIntegrityPendingParent(ctx, conn, "solo_preview_seals", "preview_id", id); err != nil || !ok {
		return false, err
	}
	var declared int
	var digest, frontier, coverage string
	err = conn.QueryRowContext(ctx, `SELECT manifest_count,manifest_digest,dependency_frontier_digest,coverage_payload_id FROM solo_preview_seals WHERE preview_id=? AND rowid>0`, id).Scan(&declared, &digest, &frontier, &coverage)
	if err != nil {
		return false, err
	}
	if int64(declared) != count {
		return false, nil
	}
	// canonical is the decoded identity witness of a restore or repair preview.
	var canonical any
	switch kind {
	case "withdrawal":
		if o.operation != "withdraw.preview" {
			return false, nil
		}
		var w, c soloWithdrawalWitness
		var args domain.SoloWithdrawPreviewArguments
		if ok, err = soloPendingPayload(ctx, conn, witnessID, o, &w); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, selectorID, o, &args); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, coverage, o, &c); err != nil || !ok {
			return false, err
		}
		if w.Version != "solo-withdrawal-witness/v1" || w.Epoch != o.epoch || w.Selector.CurrentProject != o.project || !reflect.DeepEqual(w.Arguments, args) || !reflect.DeepEqual(w, c) || w.Count != declared || w.Digest != digest || w.FrontierDigest != frontier {
			return false, nil
		}
		effects := make([]soloWithdrawalEffect, 0, declared)
		frontiers := make([]json.RawMessage, 0, declared)
		for ordinal := 1; ordinal <= declared; ordinal++ {
			e, valid, er := soloPendingPreviewEffect(ctx, conn, id, ordinal, o)
			if er != nil || !valid {
				return false, er
			}
			if e.Disposition == "conflict" || e.Disposition == "unknown" {
				return false, nil
			}
			effects = append(effects, e)
			frontiers = append(frontiers, e.Frontier)
		}
		raw, _ := json.Marshal(effects)
		fr, _ := json.Marshal(frontiers)
		if len(raw) > 262144 || soloDigest(raw) != digest || soloDigest(fr) != frontier {
			return false, nil
		}
	case "restore":
		if o.operation != "restore.preview" || o.kind != "local" || count != 0 || digest != soloDigest([]byte("[]")) {
			return false, nil
		}
		var w, c soloRestorePreviewWitness
		var args domain.SoloRestorePreviewArguments
		if ok, err = soloPendingPayload(ctx, conn, witnessID, o, &w); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, selectorID, o, &args); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, coverage, o, &c); err != nil || !ok {
			return false, err
		}
		if w.Version != "solo-restore-identity/v1" || w.ArtifactID != args.ArtifactID || w.CoreID != o.core || w.Bytes <= 0 || w.Bytes > erasureRestoreMaxBytes || w.ReceiptCutoff < 0 || w.SchemaVersion < 61 || w.SchemaVersion > SchemaVersion || !soloIntegrityHex(w.SHA256) || !soloIntegrityHex(w.WitnessDigest) || !reflect.DeepEqual(w, c) || !reflect.DeepEqual(w.Uncertainty, soloRestorePreviewUncertainty()) {
			return false, nil
		}
		var jobID string
		err = conn.QueryRowContext(ctx, `SELECT job_id FROM solo_integrity_jobs WHERE artifact_id=?`, w.ArtifactID).Scan(&jobID)
		if err != nil {
			return false, err
		}
		job, valid, er := soloPendingJob(ctx, conn, 0, jobID)
		if er != nil || !valid || job.WitnessDigest != w.WitnessDigest || job.Snapshot.SHA256 != w.SHA256 || job.Snapshot.Bytes != w.Bytes || job.Snapshot.CoreID != w.CoreID || job.Snapshot.SchemaVersion != w.SchemaVersion {
			return false, er
		}
		canonical = w
	case "repair":
		// The producer currently emits a zero-effect derived-index manifest.
		if o.operation != "rebuild.preview" || o.kind != "local" || count != 0 || digest != soloDigest([]byte("[]")) {
			return false, nil
		}
		var w, c soloFTSRepairPreviewWitness
		var args domain.SoloRebuildPreviewArguments
		if ok, err = soloPendingPayload(ctx, conn, witnessID, o, &w); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, selectorID, o, &args); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPayload(ctx, conn, coverage, o, &c); err != nil || !ok {
			return false, err
		}
		if w.Version != soloRepairVersion(soloRepairSubsystems(args.Subsystems), "input") || w.JobID != args.JobID || w.Core != o.core || w.Epoch != o.epoch || !reflect.DeepEqual(w, c) || w.Atoms < 0 || w.Events < 0 || !soloIntegrityHex(w.Schema) || !soloIntegrityHex(w.Sources) || !soloIntegrityHex(w.Copies) || !soloIntegrityHex(w.Bodies) {
			return false, nil
		}
		job, valid, er := soloPendingJob(ctx, conn, 0, args.JobID)
		if er != nil || !valid || job.WitnessDigest != w.JobWitness {
			return false, er
		}
		canonical = w
	default:
		return false, nil
	}
	var stored string
	err = conn.QueryRowContext(ctx, `SELECT content_digest FROM solo_payloads WHERE payload_id=?`, witnessID).Scan(&stored)
	if err != nil || stored != witnessHash {
		return false, err
	}
	if kind != "withdrawal" {
		// Restore and repair producers seal the digest of the canonical
		// witness VALUE (json.Marshal of the typed witness), not of its payload
		// envelope. The stored envelope must carry exactly those value bytes,
		// so no key order, duplicate or other raw variant can match.
		raw, e := json.Marshal(canonical)
		if e != nil || canonical == nil || frontier != soloDigest(raw) {
			return false, nil
		}
		var content string
		if err = conn.QueryRowContext(ctx, `SELECT content FROM solo_payloads WHERE payload_id=?`, witnessID).Scan(&content); err != nil {
			return false, err
		}
		var envelope struct {
			Value json.RawMessage `json:"value"`
		}
		if json.Unmarshal([]byte(content), &envelope) != nil || string(envelope.Value) != string(raw) {
			return false, nil
		}
	}
	return true, nil
}

func soloPendingPreviewEffect(ctx context.Context, conn *sql.Conn, id string, ordinal int, o soloPendingOwner) (e soloWithdrawalEffect, ok bool, err error) {
	var physicalRow int64
	if err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_preview_effects WHERE preview_id=? AND ordinal=?`, id, ordinal).Scan(&physicalRow); err != nil {
		return e, false, err
	}
	if ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_preview_effects", physicalRow); err != nil || !ok {
		return e, false, err
	}
	var session sql.NullString
	var sessionOrdinal sql.NullInt64
	var target, payload, digest, kind, disposition string
	var revision, head int64
	err = conn.QueryRowContext(ctx, `SELECT session_id,session_effect_ordinal,target_ref_id,target_revision,expected_head,inverse_kind,disposition,payload_id,payload_digest FROM solo_preview_effects WHERE preview_id=? AND ordinal=? AND rowid>0`, id, ordinal).Scan(&session, &sessionOrdinal, &target, &revision, &head, &kind, &disposition, &payload, &digest)
	if err != nil {
		return e, false, err
	}
	if revision < 1 || head < 1 || session.Valid != sessionOrdinal.Valid || (sessionOrdinal.Valid && sessionOrdinal.Int64 < 1) {
		return e, false, nil
	}
	if ok, err = soloPendingPayload(ctx, conn, payload, o, &e); err != nil || !ok {
		return e, false, err
	}
	if e.TargetRefID != target || e.TargetRevision != revision || e.ExpectedHead != head || e.Kind != kind || e.Disposition != disposition || e.SessionID != session.String || e.SessionOrdinal != sessionOrdinal.Int64 || (kind != "field" && kind != "create" && kind != "edge" && kind != "state" && kind != "support") || e.Target.Validate() != nil {
		return e, false, nil
	}
	if ok, err = soloIntegrityPendingTarget(ctx, conn, target); err != nil || !ok {
		return e, false, err
	}
	_, sources, valid, er := soloIntegrityPendingPayload(ctx, conn, payload)
	if er != nil || !valid || !reflect.DeepEqual(sources, e.Sources) {
		return e, false, er
	}
	var actual domain.SoloTarget
	err = conn.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=? AND rowid>0`, target).Scan(&actual.Kind, &actual.ID, &actual.ProjectScope, &actual.StateKind, &actual.EntityID)
	if err != nil || actual != e.Target {
		return e, false, err
	}
	var actualDigest string
	err = conn.QueryRowContext(ctx, `SELECT content_digest FROM solo_payloads WHERE payload_id=?`, payload).Scan(&actualDigest)
	if err != nil || actualDigest != digest {
		return e, false, err
	}
	if session.Valid {
		var match bool
		err = conn.QueryRowContext(ctx, `SELECT x.target_ref_id=? AND x.target_revision=? AND x.effect_kind=? AND s.core_id=? AND s.principal=? AND s.project_scope=? AND s.binding_kind=? AND s.binding_id=? FROM solo_session_effects x JOIN solo_sessions s USING(session_id) WHERE x.session_id=? AND x.ordinal=? AND x.rowid>0`, target, revision, kind, o.core, o.principal, o.project, o.kind, o.binding, session.String, sessionOrdinal.Int64).Scan(&match)
		if err != nil || !match {
			return e, false, err
		}
	}
	return e, true, nil
}
