package store

import (
	"context"
	"database/sql"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
)

// A disposition is a retained publication. Later grants, epochs and audits do
// not rewrite its historical parent or decision.
func soloPendingDisposition(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var command, restore, decision, reason, uncertainty string
	var cutoff int64
	err := conn.QueryRowContext(ctx, `SELECT disposition_command_id,restore_command_id,decision,reason_payload_id,receipt_cutoff,uncertainty_payload_id FROM solo_restore_dispositions WHERE rowid=?`, row).Scan(&command, &restore, &decision, &reason, &cutoff, &uncertainty)
	if err != nil {
		return false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || o.kind != "local" || o.operation != "restore.disposition" || cutoff < 0 || command == restore || (decision != "quarantine" && decision != "reset_grants") {
		return false, err
	}
	po, ok, err := soloPendingCommand(ctx, conn, restore)
	if err != nil || !ok || po.operation != "restore.apply" || po.kind != o.kind || po.core != o.core || po.binding != o.binding || po.principal != o.principal || po.project != o.project || po.at > o.at {
		return false, err
	}
	// Scalar parent bounds precede all references and protected payloads.
	for _, id := range []string{command, restore} {
		var bad bool
		err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND (rowid<=0 OR length(CAST(postcondition_payload_id AS BLOB))>36 OR length(CAST(result_payload_id AS BLOB))>36 OR length(CAST(step_digest AS BLOB))!=64)) OR (SELECT count(*) FROM solo_command_steps WHERE command_id=?)>3`, id, id).Scan(&bad)
		if err != nil || bad {
			return false, err
		}
	}
	var postID, resultID, parentID string
	var valid bool
	err = conn.QueryRowContext(ctx, `SELECT s.postcondition_payload_id,s.result_payload_id,s.previous_digest IS NULL AND s.state='complete' AND s.next_effect_ordinal=1 AND s.policy_epoch=? AND s.occurred_at=? AND (SELECT count(*) FROM solo_command_steps WHERE command_id=?)=1 AND EXISTS(SELECT 1 FROM solo_command_initial_steps WHERE command_id=? AND step=1 AND rowid>0) FROM solo_command_steps s WHERE command_id=? AND step=1 AND rowid>0`, o.epoch, o.at, command, command, command).Scan(&postID, &resultID, &valid)
	if err != nil || !valid {
		return false, err
	}
	err = conn.QueryRowContext(ctx, `SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id=? AND step=3 AND state='complete' AND rowid>0`, restore).Scan(&parentID)
	if err != nil {
		return false, err
	}
	var post soloRestoreDispositionPost
	var receipt domain.SoloRestoreDispositionReceipt
	var parent soloRestorePublication
	var why string
	var unknown []string
	for _, v := range []struct {
		id    string
		owner soloPendingOwner
		value any
	}{{postID, o, &post}, {resultID, o, &receipt}, {parentID, po, &parent}, {reason, o, &why}, {uncertainty, o, &unknown}} {
		if ok, err = soloPendingPayload(ctx, conn, v.id, v.owner, v.value); err != nil || !ok {
			return false, err
		}
	}
	if post.Version != "solo-restore-disposition-publication/v1" || !reflect.DeepEqual(post.Receipt, receipt) || !reflect.DeepEqual(post.Parent, parent) || !soloIntegrityHex(post.ParentSHA) || post.ExpiresAt <= o.at || receipt.Version != "solo-restore-disposition/v1" || receipt.CommandID != command || receipt.RestoreCommandID != restore || receipt.ArtifactID != command || receipt.CoreID != o.core || receipt.Decision != decision || receipt.ReceiptCutoff != cutoff || post.Head.Sequence != cutoff || post.Head.CoreID != o.core || !soloIntegrityHex(post.Head.Hash) || why == "" || len(why) > 2048 || !reflect.DeepEqual(unknown, soloRestorePreviewUncertainty()) || !reflect.DeepEqual(receipt.Uncertainty, unknown) || domain.ValidateSoloID(receipt.AuditID) != nil {
		return false, nil
	}
	if parent.Version != "solo-restore-publication/v1" || parent.Receipt.CommandID != restore || parent.Receipt.CoreID != o.core || parent.Receipt.Disposition != "unknown" || parent.Witness.CoreID != o.core || parent.ExpiresAt <= po.at || !reflect.DeepEqual(parent.Receipt.Uncertainty, unknown) {
		return false, nil
	}
	return soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM erasure_restore_audits WHERE rowid>0 AND audit_id=? AND core_id=? AND snapshot_sha256=? AND snapshot_cutoff=? AND head_sequence=? AND head_hash=? AND disposition='unknown' AND actor=?`, receipt.AuditID, o.core, post.ParentSHA, parent.Receipt.ReceiptCutoff, cutoff, post.Head.Hash, o.principal)
}
