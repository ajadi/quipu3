package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"reflect"
)

func soloPendingHistoricalAuthority(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	ok, err := soloIntegrityPendingRowBounds(ctx, conn, "solo_historical_authority", row)
	if err != nil || !ok || row <= 0 {
		return false, err
	}
	var kind, id, atom, core, raw, digest string
	var revision int64
	var version int
	err = conn.QueryRowContext(ctx, `SELECT image_kind,image_id,atom_id,atom_revision,core_id,authority_version,authority_metadata,authority_digest FROM solo_historical_authority WHERE rowid=?`, row).Scan(&kind, &id, &atom, &revision, &core, &version, &raw, &digest)
	if err != nil {
		return false, err
	}
	var a soloHistoricalAuthority
	if version != 1 || soloDigest([]byte(raw)) != digest || json.Unmarshal([]byte(raw), &a) != nil {
		return false, nil
	}
	expected, encoded, e := makeSoloHistoricalAuthority(core, kind, id, atom, revision, a.Objects)
	if e != nil || encoded != raw || !reflect.DeepEqual(a, expected) {
		return false, nil
	}
	snapshot := scopepolicy.Snapshot{CoreID: core, Objects: map[string]scopepolicy.Object{}}
	for _, object := range a.Objects {
		snapshot.Objects[object.ID] = object
	}
	closure, e := snapshot.GraphObjectBasis(atom)
	if e != nil || !reflect.DeepEqual(closure, a.Objects) {
		return false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM core_metadata WHERE core_id=?`, core)
	if err != nil || !ok {
		return false, err
	}
	switch kind {
	case "event":
		return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM events WHERE rowid>0 AND id=? AND atom_id=? AND atom_revision=?`, id, atom, revision)
	case "payload":
		p, _, valid, e := soloIntegrityPendingPayload(ctx, conn, id)
		if e != nil || !valid || p.Core != core {
			return false, e
		}
		ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) WHERE e.rowid>0 AND t.rowid>0 AND ? IN(e.before_payload_id,e.after_payload_id) AND t.target_kind IN('atom','relation') AND t.target_id=?`, id, atom)
		if err != nil || !ok {
			return false, err
		}
		if p.State == "receipt_redacted" {
			// After-image revision is retained independently by its producer.
			// A redacted before-image lacks that exact binding; do not guess it.
			return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) WHERE e.rowid>0 AND t.rowid>0 AND e.after_payload_id=? AND e.target_revision=? AND t.target_kind IN('atom','relation') AND t.target_id=?`, id, revision, atom)
		}
		var image soloAtomImage
		return soloIntegrityPendingValue(p, &image) && image.Present && image.Atom.ID == atom && image.Atom.Revision == revision, nil
	}
	return false, nil
}

func soloPendingBarrier(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var command, target, reason, preview string
	var revision int64
	err := conn.QueryRowContext(ctx, `SELECT command_id,target_ref_id,revision,reason_payload_id FROM solo_support_barriers WHERE rowid=?`, row).Scan(&command, &target, &revision, &reason)
	if err != nil {
		return false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || o.operation != "withdraw.apply" || revision <= 0 {
		return false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT preview_id FROM solo_commands WHERE command_id=?`, command).Scan(&preview)
	if err != nil {
		return false, err
	}
	ok, err = soloPendingPreview(ctx, conn, 0, preview)
	if err != nil || !ok {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_initial_steps i JOIN solo_command_steps s ON s.command_id=i.command_id AND s.step=i.step WHERE i.command_id=? AND i.step=1 AND s.rowid>0 AND s.state='accepted' AND s.postcondition_payload_id=?`, command, reason)
	if err != nil || !ok {
		return false, err
	}
	var post soloWithdrawalPostcondition
	ok, err = soloPendingPayload(ctx, conn, reason, o, &post)
	if err != nil || !ok {
		return false, err
	}
	var pc, witness string
	var count int
	err = conn.QueryRowContext(ctx, `SELECT p.command_id,p.witness_payload_id,z.manifest_count FROM solo_previews p JOIN solo_preview_seals z USING(preview_id) WHERE preview_id=?`, preview).Scan(&pc, &witness, &count)
	if err != nil {
		return false, err
	}
	po, ok, err := soloPendingCommand(ctx, conn, pc)
	if err != nil || !ok {
		return false, err
	}
	var w soloWithdrawalWitness
	ok, err = soloPendingPayload(ctx, conn, witness, po, &w)
	if err != nil || !ok {
		return false, err
	}
	plan := soloWithdrawalPlan{Witness: w}
	matched := false
	for i := 1; i <= count; i++ {
		effect, valid, e := soloPendingPreviewEffect(ctx, conn, preview, i, po)
		if e != nil || !valid {
			return false, e
		}
		plan.Effects = append(plan.Effects, effect)
		if effect.Disposition == "apply" {
			if effect.TargetRefID == target && effect.TargetRevision == revision {
				matched = true
			}
			for _, src := range effect.Sources {
				if src.Role == "support" && src.TargetRefID == target && src.Revision == revision {
					matched = true
				}
			}
		}
	}
	expected, e := soloWithdrawalInitialPost(preview, plan)
	return e == nil && matched && reflect.DeepEqual(expected, post), nil
}
