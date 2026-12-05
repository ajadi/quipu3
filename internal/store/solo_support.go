package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloSupportWithdrawn reads retained authority, never content or a receipt.
// The immutable preview seal attests its content-bearing manifest; this reader
// validates its SQL projection and payload metadata without rehydrating it.
// Later compensation progress cannot retire an accepted historical barrier.
func soloSupportWithdrawn(ctx context.Context, tx *sql.Tx, target domain.SoloTarget, revision int64) (bool, error) {
	if target.Validate() != nil || revision < 1 {
		return false, soloSupportIntegrity()
	}
	var ref string
	err := tx.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE target_kind=?
	 AND coalesce(target_id,'')=? AND coalesce(project_scope,'')=? AND coalesce(state_kind,'')=? AND coalesce(entity_id,'')=?`,
		target.Kind, target.ID, target.ProjectScope, target.StateKind, target.EntityID).Scan(&ref)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Keyset iteration keeps memory bounded even after repeated withdrawals of
	// the same exact version. Every matching barrier must retain valid proof.
	previous, found := "", false
	for {
		var command, reason string
		err = tx.QueryRowContext(ctx, `SELECT command_id,reason_payload_id FROM solo_support_barriers
		 WHERE target_ref_id=? AND revision=? AND command_id>? ORDER BY command_id LIMIT 1`, ref, revision, previous).Scan(&command, &reason)
		if errors.Is(err, sql.ErrNoRows) {
			return found, nil
		}
		if err != nil {
			return false, err
		}
		if err = soloSupportProof(ctx, tx, command, reason, ref, revision); err != nil {
			return false, err
		}
		previous, found = command, true
	}
}

func soloSupportIntegrity() error {
	return domain.Fail("integrity_failure", "Solo support proof is inconsistent")
}

func soloSupportProof(ctx context.Context, tx *sql.Tx, command, reason, ref string, revision int64) error {
	var core, principal, project, request, requestDigest, origin, originRequest, originDigest, selector, witness, witnessDigest, coverage, effect, effectDigest string
	var epoch int64
	err := tx.QueryRowContext(ctx, `SELECT c.core_id,c.principal,c.project_scope,c.policy_epoch,c.request_payload_id,c.request_digest,
	 p.command_id,o.request_payload_id,o.request_digest,p.selector_payload_id,p.witness_payload_id,p.witness_digest,z.coverage_payload_id,e.payload_id,e.payload_digest
	 FROM solo_commands c JOIN solo_previews p ON p.preview_id=c.preview_id
	 JOIN solo_commands o ON o.command_id=p.command_id JOIN solo_preview_seals z ON z.preview_id=p.preview_id
	 JOIN solo_preview_effects e ON e.preview_id=p.preview_id
	 WHERE c.command_id=? AND c.operation='withdraw.apply' AND o.operation='withdraw.preview' AND p.kind='withdrawal'
	 AND c.core_id=o.core_id AND c.principal=o.principal AND c.project_scope=o.project_scope
	 AND c.binding_kind=o.binding_kind AND c.binding_id=o.binding_id AND c.policy_epoch=o.policy_epoch
	 AND c.grant_id IS o.grant_id AND c.grant_revision IS o.grant_revision
	 AND p.issued_at>=o.admitted_at AND c.admitted_at>=p.issued_at AND c.admitted_at<p.expires_at
	 AND z.manifest_count=(SELECT count(*) FROM solo_preview_effects WHERE preview_id=p.preview_id)
	 AND z.manifest_count=(SELECT coalesce(max(ordinal),0) FROM solo_preview_effects WHERE preview_id=p.preview_id)
	 AND NOT EXISTS(SELECT 1 FROM solo_preview_effects x WHERE x.preview_id=p.preview_id AND x.disposition NOT IN('apply','preserve'))
	 AND e.disposition='apply' AND e.inverse_kind IN('field','create','edge','state','support')
	 AND (e.session_id IS NULL OR EXISTS(SELECT 1 FROM solo_session_effects se
	 JOIN solo_effect_seals es ON es.session_id=se.session_id AND es.ordinal=se.ordinal
	 JOIN solo_sessions ss ON ss.session_id=se.session_id WHERE se.session_id=e.session_id AND se.ordinal=e.session_effect_ordinal
	 AND se.target_ref_id=e.target_ref_id AND se.target_revision=e.target_revision AND se.effect_kind=e.inverse_kind
	 AND ss.core_id=o.core_id AND ss.principal=o.principal AND ss.project_scope=o.project_scope
	 AND ss.binding_kind=o.binding_kind AND ss.binding_id=o.binding_id))
	 AND ((e.target_ref_id=? AND e.target_revision=?) OR EXISTS(SELECT 1 FROM solo_payload_sources s
	 WHERE s.payload_id=e.payload_id AND s.role='support' AND s.target_ref_id=? AND s.revision=?)) LIMIT 1`,
		command, ref, revision, ref, revision).Scan(&core, &principal, &project, &epoch, &request, &requestDigest,
		&origin, &originRequest, &originDigest, &selector, &witness, &witnessDigest, &coverage, &effect, &effectDigest)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return soloSupportIntegrity()
	}
	check := func(id, digest string) error {
		p, _, err := soloPayloadMetadata(ctx, tx, id)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || p.Core != core || p.Principal != principal || p.Project != project || p.Epoch != epoch || (digest != "" && p.Digest != digest) {
			return soloSupportIntegrity()
		}
		return nil
	}
	for _, p := range [][2]string{{reason, ""}, {request, requestDigest}, {originRequest, originDigest}, {selector, ""}, {witness, witnessDigest}, {coverage, ""}, {effect, effectDigest}} {
		if err = check(p[0], p[1]); err != nil {
			return err
		}
	}
	for _, initial := range []struct{ id, state string }{{command, "accepted"}, {origin, "complete"}} {
		var digest, post, result string
		var at int64
		err = tx.QueryRowContext(ctx, `SELECT s.step_digest,s.postcondition_payload_id,s.result_payload_id,s.occurred_at
		 FROM solo_command_initial_steps i JOIN solo_command_steps s ON s.command_id=i.command_id AND s.step=i.step
		 JOIN solo_commands c ON c.command_id=i.command_id WHERE i.command_id=? AND i.step=1 AND s.state=?
		 AND s.previous_digest IS NULL AND s.next_effect_ordinal=1 AND s.policy_epoch=c.policy_epoch AND s.occurred_at>=c.admitted_at`, initial.id, initial.state).Scan(&digest, &post, &result, &at)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return soloSupportIntegrity()
		}
		step, err := json.Marshal(map[string]any{"command_id": initial.id, "step": 1, "previous_digest": nil, "state": initial.state, "next_effect_ordinal": 1, "policy_epoch": epoch, "postcondition_payload_id": post, "result_payload_id": result, "occurred_at": at})
		if err != nil || soloDigest(step) != digest {
			return soloSupportIntegrity()
		}
		if err = check(post, ""); err != nil {
			return err
		}
		if err = check(result, ""); err != nil {
			return err
		}
	}
	return nil
}
