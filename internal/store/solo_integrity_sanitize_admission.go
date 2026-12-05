package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A maintenance capability grants only journaled zeroing of proven unused
// ranges. It grants no GET/HISTORY or physical-copy authority. It is minted
// only by an integrity operation, which owns every unit lease it is used in;
// each zeroing unit repeats the owner, decision and admission checks below.
type soloSanitationCapability struct {
	store   *Store
	op      *soloIntegrityOperation
	owner   soloIntakeAdmission
	current func(context.Context) (soloIntakeAdmission, error)
	admit   scopepolicy.Admission
	// Immutable metadata proved in the operation's first sanitation units.
	schema    soloIntegrityContentSchema
	roots     []soloPhysicalRoot
	inventory string
	core      string
	cookie    int64
	epoch     int64
	// sanitized: every unused range was zeroed; committed: the zero check
	// passed and the read cutoff may be issued.
	sanitized, committed bool
}

func sanitationUnavailable() error {
	return domain.Fail("not_available", "structural sanitation admission unavailable")
}

// soloSanitationCandidate is the solo-structural-sanitation/v2 authorization
// candidate, emitted once per zeroing unit. Only its emitter changed: generic
// write admission and credential policy still evaluate it as any candidate.
type soloSanitationCandidate struct {
	Version, Core, Operation, Principal, Binding, Session, Project string
	Selector                                                       scopepolicy.Selector
	Epoch, MaxSourceBytes, MaxUnitPages                            int64
	Decision                                                       string
}

func (c *soloSanitationCapability) candidate(current soloIntakeAdmission) soloSanitationCandidate {
	return soloSanitationCandidate{"solo-structural-sanitation/v2", c.core, "structural_unused_zero", current.principal, current.binding, current.id, current.selector.CurrentProject, current.selector, c.epoch, soloPhysicalInventoryLimitBytes, 1, "fresh-per-unit"}
}

// zeroFence guards one zeroing unit before its page read, its page write and
// its commit: live owner, fresh WRITE decision with the project membership and
// the unchanged generation of this unit's writer transaction. The v2
// candidate goes through WritePolicy once per unit, at its first fence.
func (c *soloSanitationCapability) zeroFence(ctx context.Context, admit bool) error {
	if c == nil || c.op == nil || c.op.closed || c.op.purpose != soloIntegrityPurposeZero {
		return sanitationUnavailable()
	}
	g := c.op.lease
	if g.closed || g.tx == nil || g.parent.Value(leaseReadKey{}) != nil {
		return sanitationUnavailable()
	}
	if err := soloIntegrityContextError(ctx); err != nil {
		return err
	}
	if err := g.check(); err != nil {
		return err
	}
	if err := c.generation(ctx); err != nil {
		return err
	}
	current, err := c.current(ctx)
	if err != nil {
		return err
	}
	if !c.matches(current) {
		return sanitationUnavailable()
	}
	var bound bool
	if err = g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_sessions WHERE session_id=? AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?)`, c.owner.id, c.core, current.principal, current.binding, current.selector.CurrentProject).Scan(&bound); err != nil {
		return err
	}
	if !bound {
		return sanitationUnavailable()
	}
	snapshot, err := c.store.authorizationRootSnapshot(ctx, g.tx)
	if err != nil {
		return err
	}
	now := soloAuthorityNow(ctx)
	decision, err := soloResolve(ctx, snapshot, soloVariantRoot, current.principal, &current.selector, "write", now, false)
	if err != nil {
		return err
	}
	if _, ok := decision.Grants[current.selector.CurrentProject]; !ok || !now.Before(decision.ExpiresAt) {
		return sanitationUnavailable()
	}
	if err = decision.InitialMemberships([]string{current.selector.CurrentProject}); err != nil {
		return err
	}
	if err = g.narrowExpiry(decision.ExpiresAt); err != nil {
		return err
	}
	if admit {
		if err = admitAuthorization(ctx, c.admit, c.candidate(current)); err != nil {
			return err
		}
	}
	if err = c.generation(ctx); err != nil {
		return err
	}
	if err = soloIntegrityContextError(ctx); err != nil {
		return err
	}
	return g.check()
}

// generation compares this unit's own view with the operation's fixed
// baselines and its exactly accounted own changes.
func (c *soloSanitationCapability) generation(ctx context.Context) error {
	op := c.op
	var changes, cookie, epoch int64
	var core string
	if err := op.lease.tx.QueryRowContext(ctx, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),(SELECT epoch FROM policy_state WHERE singleton=1),(SELECT core_id FROM core_metadata)`).Scan(&changes, &cookie, &epoch, &core); err != nil {
		return err
	}
	if changes != op.changes+op.written || cookie != op.base.schema || epoch != op.base.epoch || core != op.base.core {
		return domain.Fail("conflict", "sanitation source generation changed")
	}
	return nil
}

func (c *soloSanitationCapability) matches(current soloIntakeAdmission) bool {
	return current.id == c.owner.id && current.principal == c.owner.principal && current.binding == c.owner.binding && current.kind == c.owner.kind && current.token == "" && reflect.DeepEqual(current.selector, c.owner.selector)
}

func sanitationInventoryDigest(inventory soloPhysicalInventory) string {
	h := sha256.New()
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(inventory.PageSize))
	binary.BigEndian.PutUint64(b[8:], uint64(inventory.Pages))
	_, _ = h.Write(b[:])
	for _, r := range inventory.Unused {
		binary.BigEndian.PutUint64(b[:8], uint64(r.Offset))
		binary.BigEndian.PutUint64(b[8:], uint64(r.Length))
		_, _ = h.Write(b[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
