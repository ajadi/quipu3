package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloEnrollmentBinding resolves the trusted enrollment of one write into the
// binding createSoloUsing needs, and says whether the session still takes new
// effects. A sealing or sealed session accepts no new effect (solo-operations-v1,
// "Session membership and preview"), so such a write is stored unenrolled,
// exactly as without a session. A session this principal and local binding do
// not own, or one the registry does not know, fails closed; nothing is read
// from the request.
func (s *Store) soloEnrollmentBinding(ctx context.Context, tx *sql.Tx, principal string, e scopepolicy.SoloEnrollment) (soloIntakeAdmission, bool, error) {
	var zero soloIntakeAdmission
	if domain.ValidateSoloID(e.SessionID) != nil || !scopepolicy.Text(principal) || len(principal) > 128 || !scopepolicy.Text(e.Binding) || len(e.Binding) > 128 || e.Selector.CurrentProject == "" {
		return zero, false, domain.Invalid("a trusted Solo session binding is required")
	}
	var phase string
	err := tx.QueryRowContext(ctx, `SELECT p.phase FROM solo_sessions s JOIN solo_session_phases p ON p.session_id=s.session_id WHERE s.session_id=? AND s.core_id=? AND s.principal=? AND s.binding_kind='local' AND s.binding_id=? AND s.project_scope=? ORDER BY p.revision DESC LIMIT 1`, e.SessionID, s.identity, principal, e.Binding, e.Selector.CurrentProject).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, domain.Fail("policy_rejected", "Solo session binding is unavailable")
	}
	if err != nil {
		return zero, false, err
	}
	selector := e.Selector
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(selector.RelatedScopes)
	return soloIntakeAdmission{id: e.SessionID, principal: principal, binding: e.Binding, selector: selector}, phase == "active", nil
}

// soloCompensationPreviewCopy reports whether payload is an artifact of some
// retained withdraw.preview of effect (its selector, witness, page, seal or
// result payload) made by this owner and binding. It is the predicate
// soloTypedAtom uses to leave such copies out of a creation's dependency
// frontier at planning time; apply applies it to the copies that appeared
// after the previewed plan, so that a preview taken again does not turn the
// first one's creation inverse into a conflict.
func (s *Store) soloCompensationPreviewCopy(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, effect soloWithdrawalEffect, payload string) (bool, error) {
	var copied bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_previews p
	 JOIN solo_preview_effects x ON x.preview_id=p.preview_id
	 JOIN solo_commands c ON (c.command_id=p.command_id OR c.preview_id=p.preview_id)
	 WHERE x.session_id=? AND x.session_effect_ordinal=?
	 AND c.operation='withdraw.preview' AND c.core_id=? AND c.principal=?
	 AND c.binding_kind=? AND c.binding_id=? AND c.project_scope=?
	 AND (x.payload_id=? OR p.selector_payload_id=? OR p.witness_payload_id=?
	 OR EXISTS(SELECT 1 FROM solo_preview_effects z WHERE z.preview_id=p.preview_id AND z.session_id=x.session_id AND z.payload_id=?)
	 OR EXISTS(SELECT 1 FROM solo_preview_seals z WHERE z.preview_id=p.preview_id AND z.coverage_payload_id=?)
	 OR EXISTS(SELECT 1 FROM solo_command_steps z WHERE z.command_id=c.command_id AND z.result_payload_id=?)))`,
		effect.SessionID, effect.SessionOrdinal, s.identity, owner.principal, owner.kind, owner.binding, owner.selector.CurrentProject,
		payload, payload, payload, payload, payload, payload).Scan(&copied)
	return copied, err
}
