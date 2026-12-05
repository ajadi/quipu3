package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func soloIntegrityPendingRegistryRow(ctx context.Context, conn *sql.Conn, table string, row int64) (bool, error) {
	var id string
	var ordinal int64
	var ok bool
	var err error
	switch table {
	case "solo_targets":
		err = conn.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE rowid=?`, row).Scan(&id)
		if err == nil {
			ok, err = soloIntegrityPendingTarget(ctx, conn, id)
		}
	case "solo_payloads", "solo_payload_sources", "solo_payload_seals", "solo_payload_redactions":
		err = conn.QueryRowContext(ctx, `SELECT payload_id FROM `+table+` WHERE rowid=?`, row).Scan(&id)
		if err == nil {
			_, _, ok, err = soloIntegrityPendingPayload(ctx, conn, id)
		}
	case "solo_sessions", "solo_session_phases":
		err = conn.QueryRowContext(ctx, `SELECT session_id FROM `+table+` WHERE rowid=?`, row).Scan(&id)
		if err == nil {
			ok, err = soloIntegrityPendingSession(ctx, conn, id)
		}
	case "solo_session_admissions", "solo_session_admission_seals":
		err = conn.QueryRowContext(ctx, `SELECT admission_id FROM `+table+` WHERE rowid=?`, row).Scan(&id)
		if err == nil {
			ok, err = soloIntegrityPendingAdmission(ctx, conn, id)
		}
	case "solo_session_consumers", "solo_session_consumer_receipts":
		ok, err = soloIntegrityPendingConsumer(ctx, conn, table, row)
	case "solo_commands":
		err = conn.QueryRowContext(ctx, `SELECT command_id FROM solo_commands WHERE rowid=?`, row).Scan(&id)
		if err == nil {
			ok, err = soloIntegrityPendingCommand(ctx, conn, id)
		}
	case "solo_command_initial_steps", "solo_command_steps":
		err = conn.QueryRowContext(ctx, `SELECT command_id,step FROM `+table+` WHERE rowid=?`, row).Scan(&id, &ordinal)
		if err == nil {
			ok, err = soloIntegrityPendingCommandStep(ctx, conn, id, ordinal)
		}
	case "solo_session_effects", "solo_effect_sources", "solo_effect_seals":
		err = conn.QueryRowContext(ctx, `SELECT session_id,ordinal FROM `+table+` WHERE rowid=?`, row).Scan(&id, &ordinal)
		if err == nil {
			_, ok, err = soloIntegrityPendingEffect(ctx, conn, id, ordinal)
		}
	default:
		return false, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// Parent lookup preflight is mandatory even when the physical child was bounded.
func soloIntegrityPendingParent(ctx context.Context, conn *sql.Conn, table, key string, id any) (bool, error) {
	var row int64
	err := conn.QueryRowContext(ctx, `SELECT rowid FROM `+table+` WHERE `+key+`=?`, id).Scan(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return soloIntegrityPendingRowBounds(ctx, conn, table, row)
}

func soloIntegrityPendingSession(ctx context.Context, conn *sql.Conn, id string) (bool, error) {
	ok, err := soloIntegrityPendingParent(ctx, conn, "solo_sessions", "session_id", id)
	if err != nil || !ok {
		return false, err
	}
	var core, principal, kind, binding, project string
	var label sql.NullString
	var at int64
	err = conn.QueryRowContext(ctx, `SELECT core_id,principal,binding_kind,binding_id,project_scope,label_payload_id,created_at FROM solo_sessions WHERE session_id=?`, id).Scan(&core, &principal, &kind, &binding, &project, &label, &at)
	if err != nil {
		return false, err
	}
	if domain.ValidateSoloID(id) != nil || !scopepolicy.Text(principal) || len(principal) > 512 || !scopepolicy.Text(binding) || len(binding) > 128 || (kind != "local" && kind != "client") || !scopepolicy.ScopeID(project) || !strings.HasPrefix(project, "project:") || at <= 0 {
		return false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM core_metadata WHERE core_id=?`, core)
	if err != nil || !ok {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 WHERE (SELECT count(*) FROM solo_session_admissions WHERE session_id=?)=(SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=?)`, id, id)
	if err != nil || !ok {
		return false, err
	}
	if label.Valid {
		p, _, valid, e := soloIntegrityPendingPayload(ctx, conn, label.String)
		if e != nil || !valid || p.Core != core || p.Principal != principal || p.Project != project || p.At != at {
			return false, e
		}
	}
	// Fixed three-row state machine: cardinality is checked before hydration.
	var count, max int64
	err = conn.QueryRowContext(ctx, `SELECT count(*),coalesce(max(revision),0) FROM solo_session_phases WHERE session_id=?`, id).Scan(&count, &max)
	if err != nil || count < 1 || count > 3 || count != max {
		return false, err
	}
	var previous int64
	for rev := int64(1); rev <= count; rev++ {
		var row, when int64
		var phase, command string
		var cutoff, effects sql.NullInt64
		var digest sql.NullString
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_session_phases WHERE session_id=? AND revision=?`, id, rev).Scan(&row)
		if err != nil {
			return false, err
		}
		ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_session_phases", row)
		if err != nil || !ok {
			return false, err
		}
		err = conn.QueryRowContext(ctx, `SELECT phase,command_id,occurred_at,admission_cutoff,effect_count,effects_digest FROM solo_session_phases WHERE session_id=? AND revision=?`, id, rev).Scan(&phase, &command, &when, &cutoff, &effects, &digest)
		if err != nil {
			return false, err
		}
		expected := []string{"active", "sealing", "sealed"}[rev-1]
		if phase != expected || when < at || when < previous || domain.ValidateSoloID(command) != nil {
			return false, nil
		}
		operation := "session.seal"
		if rev == 1 {
			operation = "session.begin"
		}
		ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_commands WHERE command_id=? AND operation=? AND core_id=? AND principal=? AND binding_kind=? AND binding_id=? AND project_scope=? AND admitted_at<=?`, command, operation, core, principal, kind, binding, project, when)
		if err != nil || !ok {
			return false, err
		}
		// Each producer writes the phase and its command receipt with the same
		// time. Equality binds retained metadata without assuming clock order.
		timeQuery := `SELECT 1 FROM solo_commands WHERE command_id=? AND admitted_at=?`
		if rev == 2 {
			timeQuery = `SELECT 1 FROM solo_command_steps WHERE command_id=? AND step=1 AND occurred_at=?`
		} else if rev == 3 {
			timeQuery = `SELECT 1 FROM solo_command_steps WHERE command_id=? AND state='complete' AND occurred_at=?`
		}
		ok, err = soloIntegrityPendingExists(ctx, conn, timeQuery, command, when)
		if err != nil || !ok {
			return false, err
		}
		if rev == 1 {
			if cutoff.Valid || effects.Valid || digest.Valid {
				return false, nil
			}
			ok, err = soloIntegrityPendingBegin(ctx, conn, command, id, label)
		} else {
			ok, err = soloIntegrityPendingCommand(ctx, conn, command)
			if err != nil || !ok {
				return false, err
			}
			if !cutoff.Valid || cutoff.Int64 < 0 {
				return false, nil
			}
			ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 WHERE ?=(SELECT count(*) FROM solo_session_admissions WHERE session_id=?) AND ?=(SELECT coalesce(max(ordinal),0) FROM solo_session_admissions WHERE session_id=?)`, cutoff.Int64, id, cutoff.Int64, id)
			if rev == 2 && (effects.Valid || digest.Valid) {
				return false, nil
			}
			if rev == 3 && ok && err == nil {
				if !effects.Valid || effects.Int64 < 0 || !digest.Valid || !soloIntegrityPendingHash(digest.String) {
					return false, nil
				}
				ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_session_phases p WHERE p.session_id=? AND p.revision=2 AND p.admission_cutoff=? AND NOT EXISTS(SELECT 1 FROM solo_session_admissions a JOIN solo_session_consumers c USING(admission_id) WHERE a.session_id=p.session_id AND NOT EXISTS(SELECT 1 FROM solo_session_consumer_receipts r WHERE r.admission_id=c.admission_id AND r.consumer=c.consumer))`, id, cutoff.Int64)
				if err == nil && ok {
					ok, err = soloIntegrityPendingManifest(ctx, conn, id, effects.Int64, digest.String)
				}
			}
		}
		if err != nil || !ok {
			return false, err
		}
		previous = when
	}
	return true, nil
}

func soloIntegrityPendingBegin(ctx context.Context, conn *sql.Conn, command, session string, label sql.NullString) (bool, error) {
	ok, err := soloIntegrityPendingCommand(ctx, conn, command)
	if err != nil || !ok {
		return false, err
	}
	var request, result, post string
	err = conn.QueryRowContext(ctx, `SELECT c.request_payload_id,z.result_payload_id,z.postcondition_payload_id FROM solo_commands c JOIN solo_command_steps z ON z.command_id=c.command_id AND z.step=1 WHERE c.command_id=? AND z.state='complete'`, command).Scan(&request, &result, &post)
	if err != nil {
		return false, err
	}
	var args soloBeginRequest
	p, _, ok, err := soloIntegrityPendingPayload(ctx, conn, request)
	if err != nil || !ok {
		return false, err
	}
	if p.State == "present" && !soloIntegrityPendingValue(p, &args) {
		return false, nil
	}
	if label.Valid {
		l, _, valid, e := soloIntegrityPendingPayload(ctx, conn, label.String)
		if e != nil || !valid || l.Epoch != p.Epoch {
			return false, e
		}
		if p.State == "present" && l.State == "present" {
			var a domain.SoloSessionBeginArguments
			if !soloIntegrityPendingValue(l, &a) || !reflect.DeepEqual(a, args.Arguments) {
				return false, nil
			}
		}
	}
	for _, id := range []string{result, post} {
		p, _, ok, err = soloIntegrityPendingPayload(ctx, conn, id)
		if err != nil || !ok {
			return false, err
		}
		if p.State == "present" {
			var receipt SoloSessionReceipt
			if !soloIntegrityPendingValue(p, &receipt) || receipt.CommandID != command || receipt.SessionID != session || receipt.Phase != "active" || receipt.Revision != 1 {
				return false, nil
			}
		}
	}
	return true, nil
}

func soloIntegrityPendingValue(p soloPayload, v any) bool {
	var e struct {
		Value json.RawMessage `json:"value"`
	}
	return p.State == "present" && json.Unmarshal(p.Content, &e) == nil && soloCompensationDecode(e.Value, v) == nil
}
