package store

import (
	"context"
	"database/sql"
	"time"
)

type soloStateReadAuthorityKey struct{}
type soloStateReadAuthority struct {
	store          *Store
	tx             *sql.Tx
	owner          soloIntakeAdmission
	expires        time.Time
	onExpiry       func(time.Time) error
	operations     []string
	observeSources func([]soloRetainedSource) error
}

// The serving caller, rather than an immutable receipt's author, supplies get
// authority for every retained source before the proof hydrates content.
func withSoloStateReadAuthority(ctx context.Context, s *Store, tx *sql.Tx, owner soloIntakeAdmission, onExpiry func(time.Time) error, operations ...string) context.Context {
	prior, _ := ctx.Value(soloStateReadAuthorityKey{}).(*soloStateReadAuthority)
	if prior != nil && prior.store == s && prior.tx == tx {
		if len(operations) == 0 {
			operations = prior.operations
		}
		if onExpiry == nil {
			onExpiry = prior.onExpiry
		} else if prior.onExpiry != nil {
			next := onExpiry
			onExpiry = func(v time.Time) error {
				if err := prior.onExpiry(v); err != nil {
					return err
				}
				return next(v)
			}
		}
	}
	a := &soloStateReadAuthority{store: s, tx: tx, owner: owner, onExpiry: onExpiry, operations: append([]string(nil), operations...)}
	if prior != nil && prior.store == s && prior.tx == tx {
		a.observeSources = prior.observeSources
	}
	return context.WithValue(ctx, soloStateReadAuthorityKey{}, a)
}

// Observer state is private to one read. It sees metadata only after the entire
// payload source closure has passed current serving authority and expiry checks.
func withSoloStateSourceObserver(ctx context.Context, observe func([]soloRetainedSource) error) context.Context {
	a, _ := ctx.Value(soloStateReadAuthorityKey{}).(*soloStateReadAuthority)
	if a == nil {
		return ctx
	}
	copy := *a
	copy.observeSources = observe
	return context.WithValue(ctx, soloStateReadAuthorityKey{}, &copy)
}

func (p *soloStateCompensationProof) authorizePayload(id string) error {
	m, retained, err := soloPayloadMetadata(p.ctx, p.tx, id)
	if err != nil || m.State != "present" {
		return soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "solo_payload", id); proofErr != nil {
		return soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	a, _ := p.ctx.Value(soloStateReadAuthorityKey{}).(*soloStateReadAuthority)
	if a == nil || a.store == nil || a.tx != p.tx || a.owner.principal == "" {
		return soloCompensationRecovery()
	}
	owner := a.owner
	if owner.selector.CurrentProject == "" {
		owner.selector.CurrentProject = m.Project
	}
	expires, err := a.store.soloPayloadReadAuthority(p.ctx, p.tx, owner, retained, false, a.operations...)
	if err != nil {
		return err
	}
	if !expires.IsZero() && (a.expires.IsZero() || expires.Before(a.expires)) {
		a.expires = expires
	}
	if !a.expires.IsZero() {
		if a.onExpiry != nil {
			if err := a.onExpiry(a.expires); err != nil {
				return err
			}
		}
		if !time.Now().Before(a.expires) {
			return context.DeadlineExceeded
		}
	}
	if err := soloIntegrityContextError(p.ctx); err != nil {
		return err
	}
	if a.observeSources != nil {
		return a.observeSources(append([]soloRetainedSource(nil), retained...))
	}
	return nil
}

// Preflight binds an append using metadata and authorizes its complete mixed
// manifest before any restored envelope or checkpoint body is read.
func soloStateCompensationReadPreflight(ctx context.Context, tx *sql.Tx, receipt string) error {
	var command, preview, core, principal, project string
	var epoch int64
	err := tx.QueryRowContext(ctx, `SELECT c.command_id,c.preview_id,c.core_id,c.principal,c.project_scope,c.policy_epoch FROM solo_compensation_receipts r JOIN solo_commands c ON c.command_id=r.command_id JOIN solo_preview_effects e ON e.preview_id=r.preview_id AND e.ordinal=r.effect_ordinal JOIN intake_events i ON i.receipt_id=r.event_id JOIN state_effects x ON x.receipt_id=i.receipt_id AND x.sequence=i.rowid WHERE r.event_id=? AND c.operation='withdraw.apply' AND c.preview_id=r.preview_id AND e.inverse_kind='state' AND e.disposition='apply' AND e.target_ref_id=r.target_ref_id AND i.event_type='state.compensation/1' AND i.source_namespace='solo:'||c.command_id AND x.outcome='accepted' AND x.fingerprint=i.fingerprint AND EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=c.command_id AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision)`, receipt).Scan(&command, &preview, &core, &principal, &project, &epoch)
	if err != nil {
		return soloIntegritySafeWorkError(ctx, err, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(ctx, tx, "evidence", receipt); proofErr != nil {
		return soloIntegritySafeWorkError(ctx, proofErr, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(ctx, tx, "state_effect", receipt); proofErr != nil {
		return soloIntegritySafeWorkError(ctx, proofErr, soloCompensationRecovery())
	}
	p := soloStateCompensationProof{ctx: ctx, tx: tx, remaining: stateRetentionEvents, images: map[int64]soloStateImage{}}
	return p.command(command, preview, core, principal, project, epoch)
}
