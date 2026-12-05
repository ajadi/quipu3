package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// The synchronous adapter is used by direct artifact-control callers. Physical
// receipt inventory uses the one-event step below and persists its continuation.
func soloPendingStateCompensation(ctx context.Context, conn *sql.Conn, command string, ordinal int64, preview, event, target string, revision int64, payload string) (bool, error) {
	var progress SoloIntegrityPendingStateCursor
	for {
		valid, err := soloPendingStateCompensationStep(ctx, conn, command, ordinal, preview, event, target, revision, payload, &progress)
		if err != nil || !valid {
			return false, err
		}
		if progress.Stage == 2 {
			return true, nil
		}
	}
}

// Each successful call proves exactly one accepted event against a fixed retained
// receipt cutoff. Only an admitted, chained job page may supply progress; it is
// not a caller-selected offset. No content or inverse image is saved in the cursor.
func soloPendingStateCompensationStep(ctx context.Context, conn *sql.Conn, command string, ordinal int64, preview, event, target string, revision int64, payload string, progress *SoloIntegrityPendingStateCursor) (bool, error) {
	p, _, ok, err := soloIntegrityPendingPayload(ctx, conn, payload)
	if err != nil || !ok {
		return false, err
	}
	var r soloCompensationStateReceipt
	if !soloIntegrityPendingValue(p, &r) || r.Version != "solo-compensation-state/v1" || r.CommandID != command || r.EffectOrdinal != ordinal || r.EventID != event || r.After.Revision != revision || r.Target.Kind != "state" || r.After.Sequence <= 0 {
		return false, nil
	}
	t := r.Target
	if err = erasureStateAvailable(ctx, conn, t.ProjectScope, t.StateKind, t.EntityID); err != nil {
		return false, nil
	}
	if *progress == (SoloIntegrityPendingStateCursor{}) {
		// ReceiptRow is assigned by the physical dispatcher, not by this adapter.
		progress.Version = 1
		progress.CutoffSequence = r.After.Sequence
		progress.Stage = 1
	}
	if progress.Version != 1 || progress.Stage != 1 || progress.CutoffSequence != r.After.Sequence || progress.LastSequence < 0 || progress.LastSequence >= r.After.Sequence || progress.ImageSequence != progress.LastSequence {
		return false, nil
	}
	current := soloStateImage{}
	if progress.ImageSequence != 0 {
		current, ok, err = soloPendingStatePriorImage(ctx, conn, t, progress.ImageSequence, false)
		if err != nil || !ok {
			return false, err
		}
	}
	last := progress.LastSequence
	// Inventory the physical effect first. Missing parents cannot disappear in an
	// inner join. All scalar metadata is bounded before the envelope is copied.
	var effectRow int64
	err = conn.QueryRowContext(ctx, `SELECT rowid FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence>? AND sequence<=? ORDER BY sequence LIMIT 1`, t.ProjectScope, t.StateKind, t.EntityID, last, r.After.Sequence).Scan(&effectRow)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var bounded bool
	err = conn.QueryRowContext(ctx, `SELECT coalesce(x.rowid>0 AND e.rowid>0 AND a.rowid>0 AND e.payload_state='original' AND x.fingerprint=e.fingerprint AND length(CAST(e.source_namespace AS BLOB))<=128 AND length(CAST(e.event_id AS BLOB))<=128 AND length(CAST(e.event_type AS BLOB))<=64 AND length(CAST(a.project_scope AS BLOB))<=512 AND length(CAST(e.envelope AS BLOB))<=65536 AND length(e.receipt_id)=36 AND length(e.fingerprint)=64 AND length(CAST(a.fingerprint AS BLOB))=64 AND length(CAST(e.scopes AS BLOB))<=512 AND length(CAST(a.principal AS BLOB))<=512,0) FROM state_effects x LEFT JOIN intake_events e ON e.rowid=x.sequence AND e.receipt_id=x.receipt_id LEFT JOIN state_authority a ON a.receipt_id=x.receipt_id WHERE x.rowid=?`, effectRow).Scan(&bounded)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !bounded {
		return false, nil
	}
	var seq, rev, observed, occurred, epoch int64
	var id, kind, source, fingerprint, scopes, raw, principal, afp, aproj string
	err = conn.QueryRowContext(ctx, `SELECT x.sequence,x.revision,e.receipt_id,e.event_type,e.source_namespace,e.fingerprint,e.scopes,e.envelope,e.observed_at,e.occurred_at,a.principal,a.policy_epoch,a.fingerprint,a.project_scope FROM state_effects x JOIN intake_events e ON e.rowid=x.sequence AND e.receipt_id=x.receipt_id JOIN state_authority a ON a.receipt_id=x.receipt_id WHERE x.rowid=?`, effectRow).Scan(&seq, &rev, &id, &kind, &source, &fingerprint, &scopes, &raw, &observed, &occurred, &principal, &epoch, &afp, &aproj)
	if err != nil {
		return false, err
	}
	if epoch <= 0 || observed <= 0 || rev <= current.Revision || afp != fingerprint || aproj != t.ProjectScope {
		return false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM evidence_records WHERE rowid>0 AND evidence_id=? AND evidence_version=1 AND trusted_source=? AND memberships=? AND occurred_at=? AND observed_at=?`, id, source, scopes, occurred, observed)
	if err != nil || !ok {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM erasure_objects WHERE (object_kind IN('evidence','state_effect') AND object_id=?)`, id)
	if err != nil || ok {
		return false, err
	}
	parsed, e := intake.Parse([]byte(raw))
	wantScopes, _ := json.Marshal([]string{t.ProjectScope})
	if e != nil || parsed.Fingerprint != fingerprint || parsed.ProjectScope() != t.ProjectScope || parsed.OccurredAt.UnixMicro() != occurred || scopes != string(wantScopes) {
		return false, nil
	}
	prior := current
	switch kind {
	case "state.change/1":
		c, e := intake.StatePayload(parsed)
		if e != nil || c.Kind != t.StateKind || c.EntityID != t.EntityID || c.Revision != rev || stateOutcome(c, StateView{Revision: prior.Revision, Status: prior.Status, Detail: prior.Detail}) != "accepted" {
			return false, nil
		}
		current = soloStateImage{Present: true, Revision: rev, Status: c.Status, Detail: c.Detail, Sequence: seq, UpdatedAt: observed}
	case "state.compensation/1":
		c, e := intake.StateCompensationPayload(parsed)
		if e != nil || parsed.Envelope.EventID != id || source != "solo:"+c.CommandID || c.Kind != t.StateKind || c.EntityID != t.EntityID || c.Revision != rev || c.ExpectedRevision != prior.Revision {
			return false, nil
		}
		var compRow int64
		err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_compensation_receipts WHERE command_id=? AND effect_ordinal=? AND preview_id=? AND event_id=?`, c.CommandID, c.EffectOrdinal, c.PreviewID, id).Scan(&compRow)
		if err != nil {
			return false, err
		}
		if ok, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_compensation_receipts", compRow); err != nil || !ok {
			return false, err
		}
		var rid, ref string
		var actualRevision int64
		err = conn.QueryRowContext(ctx, `SELECT result_payload_id,target_ref_id,resulting_revision FROM solo_compensation_receipts WHERE rowid=?`, compRow).Scan(&rid, &ref, &actualRevision)
		if err != nil {
			return false, err
		}
		owner, valid, e := soloPendingCommand(ctx, conn, c.CommandID)
		if e != nil || !valid || owner.operation != "withdraw.apply" || owner.principal != principal || owner.project != t.ProjectScope {
			return false, e
		}
		if ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_commands WHERE command_id=? AND preview_id=?`, c.CommandID, c.PreviewID); err != nil || !ok {
			return false, err
		}
		if ok, err = soloPendingPreview(ctx, conn, 0, c.PreviewID); err != nil || !ok {
			return false, err
		}
		var previewCommand string
		if err = conn.QueryRowContext(ctx, `SELECT command_id FROM solo_previews WHERE preview_id=?`, c.PreviewID).Scan(&previewCommand); err != nil {
			return false, err
		}
		previewOwner, valid, e := soloPendingCommand(ctx, conn, previewCommand)
		if e != nil || !valid {
			return false, e
		}
		effect, valid, e := soloPendingPreviewEffect(ctx, conn, c.PreviewID, int(c.EffectOrdinal), previewOwner)
		if e != nil || !valid || effect.Target != t || effect.TargetRefID != ref || effect.Kind != "state" || effect.OriginKind != "intake" || effect.OriginID != c.OriginalReceiptID || effect.Disposition != "apply" {
			return false, e
		}
		var inverse soloTypedInverse
		if soloCompensationDecode(effect.Inverse, &inverse) != nil || inverse.Kind != "state" || inverse.Target != t || inverse.ExpectedHead != effect.ExpectedHead || inverse.State == nil || inverse.Atom != nil {
			return false, nil
		}
		original, beforeOriginal, valid, e := soloPendingStateOriginal(ctx, conn, t, c.OriginalReceiptID, seq)
		if e != nil {
			return false, e
		}
		if !valid || !original.Present || original.Revision != effect.TargetRevision || beforeOriginal != *inverse.State {
			return false, nil
		}
		result, sources, valid, e := soloIntegrityPendingPayload(ctx, conn, rid)
		if e != nil || !valid {
			return false, e
		}
		var receipt soloCompensationStateReceipt
		if !soloIntegrityPendingValue(result, &receipt) || receipt.Version != "solo-compensation-state/v1" || receipt.CommandID != c.CommandID || receipt.EffectOrdinal != c.EffectOrdinal || receipt.EventID != id || receipt.Target != t || receipt.OriginalReceiptID != c.OriginalReceiptID || receipt.Before != prior || result.Core != owner.core || result.Epoch != epoch || result.Principal != principal || result.Project != t.ProjectScope || result.At != observed || result.At < owner.at || actualRevision != rev {
			return false, nil
		}
		want := append(slices.Clone(effect.Sources), soloPayloadSource{TargetRefID: ref, Revision: rev, Role: "privacy"})
		slices.SortFunc(want, compareSoloPayloadSource)
		want = slices.Compact(want)
		if !reflect.DeepEqual(want, sources) {
			return false, nil
		}
		if ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_support_barriers WHERE rowid>0 AND command_id=? AND target_ref_id=? AND revision=?`, c.CommandID, ref, effect.TargetRevision); err != nil || !ok {
			return false, err
		}
		if ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_steps WHERE rowid>0 AND command_id=? AND policy_epoch=? AND state IN('barrier_committed','running') AND occurred_at<=? AND next_effect_ordinal<=? AND ?<next_effect_ordinal+16`, c.CommandID, result.Epoch, observed, c.EffectOrdinal, c.EffectOrdinal); err != nil || !ok {
			return false, err
		}
		var earlier int64
		var previousReceipt string
		err = conn.QueryRowContext(ctx, `SELECT count(*),coalesce((SELECT event_id FROM solo_compensation_receipts WHERE command_id=? AND target_ref_id=? AND effect_ordinal<? ORDER BY effect_ordinal DESC LIMIT 1),'') FROM solo_compensation_receipts WHERE command_id=? AND target_ref_id=? AND effect_ordinal<?`, c.CommandID, ref, c.EffectOrdinal, c.CommandID, ref, c.EffectOrdinal).Scan(&earlier, &previousReceipt)
		if err != nil || c.ExpectedRevision != effect.ExpectedHead+earlier {
			return false, err
		}
		if earlier > 0 {
			var priorReceipt string
			if err = conn.QueryRowContext(ctx, `SELECT receipt_id FROM state_effects WHERE sequence=?`, prior.Sequence).Scan(&priorReceipt); err != nil {
				return false, err
			}
			if priorReceipt != previousReceipt {
				return false, nil
			}
		}
		current = *inverse.State
		current.Revision = rev
		current.Sequence = seq
		current.UpdatedAt = observed
		if c.Present != current.Present || c.Status != current.Status || c.Detail != current.Detail || receipt.After != current {
			return false, nil
		}
		if id == event && (rid != payload || ref != target || c.CommandID != command || c.PreviewID != preview || c.EffectOrdinal != ordinal) {
			return false, nil
		}
	default:
		return false, nil
	}
	if seq <= last || seq > r.After.Sequence {
		return false, nil
	}
	if seq == r.After.Sequence && (id != event || current != r.After || prior != r.Before) {
		return false, nil
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	progress.LastSequence = seq
	progress.ImageSequence = seq
	if seq == r.After.Sequence {
		progress.Stage = 2
	}
	return true, nil
}

// Earlier rows have already been proved by this admitted job continuation. Re-read only the two
// required immutable images, avoiding a lifetime-sized in-memory image cache.
func soloPendingStateOriginal(ctx context.Context, conn *sql.Conn, t domain.SoloTarget, id string, before int64) (soloStateImage, soloStateImage, bool, error) {
	var seq int64
	err := conn.QueryRowContext(ctx, `SELECT sequence FROM state_effects WHERE receipt_id=? AND project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<?`, id, t.ProjectScope, t.StateKind, t.EntityID, before).Scan(&seq)
	if err != nil {
		return soloStateImage{}, soloStateImage{}, false, err
	}
	original, ok, err := soloPendingStatePriorImage(ctx, conn, t, seq, false)
	if err != nil || !ok {
		return original, soloStateImage{}, false, err
	}
	prior, ok, err := soloPendingStatePriorImage(ctx, conn, t, seq, true)
	return original, prior, ok, err
}
func soloPendingStatePriorImage(ctx context.Context, conn *sql.Conn, t domain.SoloTarget, seq int64, previous bool) (soloStateImage, bool, error) {
	var image soloStateImage
	if previous {
		err := conn.QueryRowContext(ctx, `SELECT sequence FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<? ORDER BY sequence DESC LIMIT 1`, t.ProjectScope, t.StateKind, t.EntityID, seq).Scan(&seq)
		if err == sql.ErrNoRows {
			return image, true, nil
		}
		if err != nil {
			return image, false, err
		}
	}
	var valid bool
	err := conn.QueryRowContext(ctx, `SELECT rowid>0 AND payload_state='original' AND length(CAST(envelope AS BLOB))<=65536 AND length(event_type)<=64 AND length(receipt_id)=36 FROM intake_events WHERE rowid=?`, seq).Scan(&valid)
	if err != nil || !valid {
		return image, false, err
	}
	var raw, kind, id string
	var observed int64
	err = conn.QueryRowContext(ctx, `SELECT envelope,event_type,receipt_id,observed_at FROM intake_events WHERE rowid=?`, seq).Scan(&raw, &kind, &id, &observed)
	if err != nil {
		return image, false, err
	}
	parsed, err := intake.Parse([]byte(raw))
	if err != nil || parsed.ProjectScope() != t.ProjectScope {
		return image, false, err
	}
	if kind == "state.change/1" {
		c, e := intake.StatePayload(parsed)
		if e != nil || c.Kind != t.StateKind || c.EntityID != t.EntityID {
			return image, false, e
		}
		return soloStateImage{Present: true, Revision: c.Revision, Status: c.Status, Detail: c.Detail, Sequence: seq, UpdatedAt: observed}, true, nil
	}
	if kind != "state.compensation/1" {
		return image, false, nil
	}
	var payload string
	var compRow int64
	err = conn.QueryRowContext(ctx, `SELECT rowid FROM solo_compensation_receipts WHERE event_id=? AND rowid>0`, id).Scan(&compRow)
	if err != nil {
		return image, false, err
	}
	if valid, err = soloIntegrityPendingRowBounds(ctx, conn, "solo_compensation_receipts", compRow); err != nil || !valid {
		return image, false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT result_payload_id FROM solo_compensation_receipts WHERE event_id=? AND rowid>0`, id).Scan(&payload)
	if err != nil {
		return image, false, err
	}
	p, _, ok, err := soloIntegrityPendingPayload(ctx, conn, payload)
	if err != nil || !ok {
		return image, false, err
	}
	var r soloCompensationStateReceipt
	if !soloIntegrityPendingValue(p, &r) || r.EventID != id || r.Target != t || r.After.Sequence != seq || r.After.UpdatedAt != observed {
		return image, false, nil
	}
	return r.After, true, nil
}

// Active cursors belong exclusively to receipt inventory. The external row
// cursor stays before ReceiptRow until the cutoff event is fully proved.
func soloIntegrityPendingStateCursorValid(c SoloIntegrityScanCursor) bool {
	p := c.PendingState
	if p == (SoloIntegrityPendingStateCursor{}) {
		return true
	}
	return c.Phase == "pending_work" && c.Generation >= 0 && c.Generation < int64(len(soloIntegrityPendingWorkTables)) && soloIntegrityPendingWorkTables[c.Generation] == "solo_compensation_receipts" && p.Version == 1 && p.Stage == 1 && p.ReceiptRow > c.After && p.CutoffSequence > 0 && p.LastSequence > 0 && p.LastSequence < p.CutoffSequence && p.ImageSequence == p.LastSequence
}

// A receipt header lookup determines whether the typed State replay seam owns
// this row. Atom receipts keep their existing fixed typed proof.
func soloPendingStateReceiptStep(ctx context.Context, conn *sql.Conn, row int64, progress *SoloIntegrityPendingStateCursor) (state, valid bool, err error) {
	var command, preview, event, target, payload string
	var ordinal, revision int64
	err = conn.QueryRowContext(ctx, `SELECT command_id,effect_ordinal,preview_id,event_id,target_ref_id,resulting_revision,result_payload_id FROM solo_compensation_receipts WHERE rowid=?`, row).Scan(&command, &ordinal, &preview, &event, &target, &revision, &payload)
	if err != nil {
		return false, false, err
	}
	valid, err = soloIntegrityPendingTarget(ctx, conn, target)
	if err != nil || !valid {
		return progress.Version != 0, false, err
	}
	var kind string
	if err = conn.QueryRowContext(ctx, `SELECT target_kind FROM solo_targets WHERE target_ref_id=?`, target).Scan(&kind); err != nil {
		return false, false, err
	}
	if kind != "state" {
		return false, false, nil
	}
	valid, err = soloPendingStateCompensationStep(ctx, conn, command, ordinal, preview, event, target, revision, payload, progress)
	if valid && err == nil {
		progress.ReceiptRow = row
	}
	return true, valid, err
}
