package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func soloIntegrityPendingCommand(ctx context.Context, conn *sql.Conn, id string) (bool, error) {
	ok, err := soloIntegrityPendingParent(ctx, conn, "solo_commands", "command_id", id)
	if err != nil || !ok {
		return false, err
	}
	var core, principal, kind, binding, project, operation, digest, request string
	var epoch, at int64
	var preview, grant sql.NullString
	var revision sql.NullInt64
	err = conn.QueryRowContext(ctx, `SELECT core_id,principal,binding_kind,binding_id,project_scope,operation,request_digest,request_payload_id,preview_id,grant_id,grant_revision,policy_epoch,admitted_at FROM solo_commands WHERE command_id=?`, id).Scan(&core, &principal, &kind, &binding, &project, &operation, &digest, &request, &preview, &grant, &revision, &epoch, &at)
	if err != nil || domain.ValidateSoloID(id) != nil || !soloIntegrityPendingHash(digest) || !strings.HasPrefix(project, "project:") {
		return false, err
	}
	ok, err = soloIntegrityPendingHistoricalBinding(ctx, conn, kind, binding, principal, project, grant, revision, epoch, at)
	if err != nil || !ok {
		return false, err
	}
	p, sources, ok, err := soloIntegrityPendingPayload(ctx, conn, request)
	if err != nil || !ok || p.Core != core || p.Principal != principal || p.Project != project || p.Epoch != epoch || p.Digest != digest || p.At != at {
		return false, err
	}
	if !soloIntegrityPendingRequestSources(operation, len(sources)) {
		return false, nil
	}
	if p.State == "present" {
		if operation == "integrity.start" {
			var w soloIntegrityJobWitness
			if !soloIntegrityPendingValue(p, &w) || w.Version != "solo-integrity-witness/v1" && w.Version != "solo-integrity-witness/v2" {
				return false, nil
			}
		} else if operation == "integrity.step" {
			var v struct {
				JobID         string                  `json:"job_id"`
				Before        SoloIntegrityScanCursor `json:"before"`
				WitnessDigest string                  `json:"witness_digest"`
			}
			if !soloIntegrityPendingValue(p, &v) || domain.ValidateSoloID(v.JobID) != nil || !soloIntegrityPendingHash(v.WitnessDigest) {
				return false, nil
			}
		} else {
			var v struct {
				Version   string               `json:"version"`
				Operation string               `json:"operation"`
				Selector  scopepolicy.Selector `json:"selector"`
				Arguments json.RawMessage      `json:"arguments"`
				CommandID string               `json:"command_id"`
			}
			if !soloIntegrityPendingValue(p, &v) || v.Operation != operation || v.CommandID != id || v.Selector.CurrentProject != project || len(v.Arguments) == 0 || string(v.Arguments) == "null" {
				return false, nil
			}
			version := domain.SoloOperationsVersion
			if operation == "rebuild.preview" || operation == "rebuild.apply" || operation == "restore.preview" || operation == "restore.apply" || operation == "restore.disposition" {
				version = "solo-request/v1"
			}
			if v.Version != version {
				return false, nil
			}
			if !soloIntegrityPendingCommandArguments(operation, v.Arguments, preview) {
				return false, nil
			}
		}
	}
	if kind == "client" && (operation == "integrity.start" || operation == "integrity.step" || strings.HasPrefix(operation, "rebuild.") || strings.HasPrefix(operation, "restore.") || operation == "snapshot") {
		return false, nil
	}
	ok, err = soloIntegrityPendingParent(ctx, conn, "solo_command_initial_steps", "command_id", id)
	if err != nil || !ok {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_initial_steps WHERE command_id=? AND step=1`, id)
	if err != nil || !ok {
		return false, err
	}
	apply := operation == "withdraw.apply" || operation == "rebuild.apply" || operation == "restore.apply"
	var manifest int64
	if apply {
		if !preview.Valid {
			return false, nil
		}
		ok, err = soloIntegrityPendingParent(ctx, conn, "solo_previews", "preview_id", preview.String)
		if err != nil || !ok {
			return false, err
		}
		ok, err = soloIntegrityPendingParent(ctx, conn, "solo_preview_seals", "preview_id", preview.String)
		if err != nil || !ok {
			return false, err
		}
		expected := "withdrawal"
		if operation == "rebuild.apply" {
			expected = "repair"
		}
		if operation == "restore.apply" {
			expected = "restore"
		}
		err = conn.QueryRowContext(ctx, `SELECT z.manifest_count FROM solo_previews p JOIN solo_preview_seals z USING(preview_id) JOIN solo_commands c ON c.command_id=p.command_id WHERE p.preview_id=? AND p.kind=? AND c.core_id=? AND c.principal=? AND c.binding_kind=? AND c.binding_id=? AND c.project_scope=? AND c.policy_epoch=? AND c.grant_id IS ? AND c.grant_revision IS ? AND p.issued_at<=? AND p.expires_at>?`, preview.String, expected, core, principal, kind, binding, project, epoch, grant, revision, at, at).Scan(&manifest)
		if err != nil || manifest < 0 {
			return false, err
		}
	}
	var count, max int64
	err = conn.QueryRowContext(ctx, `SELECT count(*),coalesce(max(step),0) FROM solo_command_steps WHERE command_id=?`, id).Scan(&count, &max)
	if err != nil || count < 1 || count != max {
		return false, err
	}
	var previous soloWithdrawalRetainedStep
	barrier := false
	for n := int64(1); n <= count; n++ {
		if err = ctx.Err(); err != nil {
			return false, err
		}
		var row int64
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_command_steps WHERE command_id=? AND step=?`, id, n).Scan(&row)
		if err != nil {
			return false, err
		}
		ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_command_steps", row)
		if err != nil || !ok {
			return false, err
		}
		var v soloWithdrawalRetainedStep
		err = conn.QueryRowContext(ctx, `SELECT step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE rowid=?`, row).Scan(&v.Number, &v.Previous, &v.Digest, &v.State, &v.Cursor, &v.Epoch, &v.PostID, &v.ResultID, &v.At)
		if err != nil || v.Number != n || v.Cursor < 1 || v.Epoch < 1 || v.At < at || v.Digest != soloWithdrawalStepDigest(id, v) {
			return false, err
		}
		switch v.State {
		case "accepted", "barrier_committed", "running", "suspended", "recovery_required", "complete", "failed":
		default:
			return false, nil
		}
		if n == 1 {
			if v.Previous.Valid || v.Cursor != 1 || v.Epoch != epoch {
				return false, nil
			}
		} else if !v.Previous.Valid || v.Previous.String != previous.Digest || previous.State == "complete" || previous.State == "failed" || v.Cursor < previous.Cursor || v.Cursor-previous.Cursor > 16 || v.At < previous.At {
			return false, nil
		}
		if apply {
			if v.Cursor > manifest+1 || (n == 1 && v.State != "accepted") || (v.State == "complete" && v.Cursor != manifest+1) || (n > 1 && v.Epoch < previous.Epoch) || ((v.State == "running" || v.State == "complete") && !barrier) {
				return false, nil
			}
			if n > 1 && previous.State == "accepted" && v.State != "barrier_committed" && v.State != "suspended" && v.State != "recovery_required" && v.State != "failed" {
				return false, nil
			}
			if n > 1 && (previous.State == "suspended" || previous.State == "recovery_required") && v.State != "barrier_committed" && v.State != "running" && v.State != "suspended" && v.State != "recovery_required" && v.State != "failed" {
				return false, nil
			}
			missing, e := soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND e.ordinal<? AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r WHERE r.command_id=? AND r.effect_ordinal=e.ordinal)`, preview.String, v.Cursor, id)
			if e != nil || missing {
				return false, e
			}
			if v.State == "barrier_committed" && operation == "withdraw.apply" {
				missing, e = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND (NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision) OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support' AND NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=s.target_ref_id AND b.revision=s.revision)))`, preview.String, id, id)
				if e != nil || missing {
					return false, e
				}
			}
		} else if v.Cursor != 1 || (operation != "session.seal" && (count != 1 || v.State != "complete")) || (operation == "session.seal" && v.State != "running" && v.State != "suspended" && v.State != "complete") {
			return false, nil
		}
		for _, pid := range []string{v.PostID, v.ResultID} {
			result, _, valid, e := soloIntegrityPendingPayload(ctx, conn, pid)
			if e != nil || !valid || result.Core != core || result.Principal != principal || result.Project != project || result.Epoch != v.Epoch {
				return false, e
			}
		}
		barrier = barrier || v.State == "barrier_committed"
		previous = v
	}
	return true, nil
}

// soloIntegrityPendingRequestSources reports whether a command of operation
// may have a request payload with that many sealed sources. Only a correction
// quotes the memories it changes: its request carries the sources of its
// original act. The payload check has already matched them to the payload's
// seal and found every referenced revision; it does not compare them with the
// command's arguments.
func soloIntegrityPendingRequestSources(operation string, sources int) bool {
	switch operation {
	case "correct.value", "correct.assertion", "correct.supersession":
		return true
	}
	return sources == 0
}

func soloIntegrityPendingCommandStep(ctx context.Context, conn *sql.Conn, id string, step int64) (bool, error) {
	if step < 1 {
		return false, nil
	}
	ok, err := soloIntegrityPendingCommand(ctx, conn, id)
	if err != nil || !ok {
		return false, err
	}
	return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_steps WHERE command_id=? AND step=?`, id, step)
}

func soloIntegrityPendingCommandArguments(operation string, raw json.RawMessage, preview sql.NullString) bool {
	switch operation {
	case "session.begin":
		var v domain.SoloSessionBeginArguments
		return soloCompensationDecode(raw, &v) == nil
	case "session.seal":
		var v domain.SoloSessionSealArguments
		return soloCompensationDecode(raw, &v) == nil && domain.ValidateSoloID(v.SessionID) == nil
	case "withdraw.apply", "rebuild.apply", "restore.apply":
		var v domain.SoloApplyArguments
		return soloCompensationDecode(raw, &v) == nil && preview.Valid && v.PreviewID == preview.String
	case "command.resume":
		var v domain.SoloResumeArguments
		return soloCompensationDecode(raw, &v) == nil && domain.ValidateSoloID(v.TargetCommandID) == nil
	case "withdraw.preview":
		var v domain.SoloWithdrawPreviewArguments
		return soloCompensationDecode(raw, &v) == nil && (v.SessionID == "" || domain.ValidateSoloID(v.SessionID) == nil)
	case "rebuild.preview":
		var v domain.SoloRebuildPreviewArguments
		return soloCompensationDecode(raw, &v) == nil && domain.ValidateSoloID(v.JobID) == nil
	case "restore.preview":
		var v domain.SoloRestorePreviewArguments
		return soloCompensationDecode(raw, &v) == nil && domain.ValidateSoloID(v.ArtifactID) == nil
	case "restore.disposition":
		var v domain.SoloRestoreDispositionArguments
		return soloCompensationDecode(raw, &v) == nil && domain.ValidateSoloID(v.RestoreCommandID) == nil
	case "correct.value", "correct.assertion", "correct.supersession":
		var v domain.SoloCorrectArguments
		return soloCompensationDecode(raw, &v) == nil && "correct."+v.Kind == operation
	default:
		return false
	}
}
