package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This authenticates current memberships and their exact immutable audit chains.
// It proves read authority, not historical membership-admin write admission.
// Deleted histories without a current head fail closed; no copy right is issued.
type soloIntegrityContentMembership struct {
	Core, Schema, AtomSources, AtomCopies, Digest string
	Epoch, Memberships, History                   int64
}

type soloIntegrityMembershipCursor struct {
	guard, atoms *soloIntegrityAtomSourceCursor
	copies       *soloIntegrityAtomCopyCursor
	sources      soloIntegrityAtomSources
	copySources  soloIntegrityAtomCopies
	last, rows   int64
	first, done  bool
	history      int64
	pending      *soloMembershipChain
}

type soloMembershipChain struct {
	row, revision, next, previous, created int64
	atom, scope                            string
	founding                               bool
}

func (s *Store) beginSoloIntegrityContentMembership(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor) (*soloIntegrityMembershipCursor, error) {
	if s == nil || atoms == nil || copies == nil || atoms.store != s || !soloIntegrityCatalogSameSource(atoms, copies.guard) {
		return nil, domain.Fail("not_available", "membership requires matching completed atom and copy cursors")
	}
	work := ctx
	sources, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	copySources, err := copies.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *atoms
	guard.digest = sha256.New()
	if err = guard.encode([]any{"solo-content-membership/v1", sources, copySources, guard.owner.principal, guard.owner.binding}); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return &soloIntegrityMembershipCursor{guard: &guard, atoms: atoms, copies: copies, sources: sources, copySources: copySources, first: true}, nil
}

func (c *soloIntegrityMembershipCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityMembershipCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.atoms == nil || c.copies == nil || !soloIntegrityCatalogSameSource(c.guard, c.atoms) || !soloIntegrityCatalogSameSource(c.guard, c.copies.guard) {
		return domain.Fail("not_available", "membership source binding differs")
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	a, err := c.atoms.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	b, err := c.copies.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if a != c.sources || b != c.copySources {
		return domain.Fail("conflict", "membership prerequisites changed")
	}
	return nil
}

// One row per Step keeps variable metadata and its founding seal within 64KiB.
// Scalar lengths and canonical audit predicates precede actor/reason hydration.
func (c *soloIntegrityMembershipCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, domain.Fail("not_available", "membership cursor is missing")
	}
	g := c.guard
	defer func() {
		if err != nil {
			done = false
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.done {
		return true, nil
	}
	if c.pending != nil {
		return false, c.audit(work)
	}
	var row, size int64
	err = g.lease.tx.QueryRowContext(work, `SELECT rowid,length(CAST(atom_id AS BLOB))+length(CAST(scope_id AS BLOB))+length(CAST(actor AS BLOB))+length(CAST(reason AS BLOB))+length(CAST(policy_version AS BLOB)) FROM atom_memberships WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row, &size)
	if err == sql.ErrNoRows {
		var orphan bool
		if err = g.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM membership_events e WHERE NOT EXISTS(SELECT 1 FROM atom_memberships m WHERE m.atom_id=e.atom_id AND m.scope_id=e.scope_id))`).Scan(&orphan); err != nil {
			return false, err
		}
		if orphan {
			return false, domain.Fail("not_available", "deleted membership history lacks a current canonical head")
		}
		c.done = true
		return true, c.fence(work)
	}
	if err != nil {
		return false, err
	}
	if size < 0 || size > 65536-1024 {
		return false, domain.Fail("backpressure", "membership metadata exceeds its budget")
	}
	var atom, scope, event string
	var revision, active, changed, created, sealBytes int64
	var exact bool
	// Uniqueness plus exact count/min/max proves contiguous canonical revisions.
	// Audit bytes remain unread until parent and destination read authority pass.
	err = g.lease.tx.QueryRowContext(work, `SELECT m.atom_id,m.scope_id,m.revision,m.active,m.changed_at,a.created_at,e.id,
	 (SELECT count(*) FROM membership_events h WHERE h.atom_id=m.atom_id AND h.scope_id=m.scope_id)=m.revision AND (SELECT min(revision) FROM membership_events h WHERE h.atom_id=m.atom_id AND h.scope_id=m.scope_id)=1 AND (SELECT max(revision) FROM membership_events h WHERE h.atom_id=m.atom_id AND h.scope_id=m.scope_id)=m.revision AND EXISTS(SELECT 1 FROM membership_events h WHERE h.atom_id=m.atom_id AND h.scope_id=m.scope_id AND h.revision=m.revision AND h.action=CASE WHEN m.revision=1 THEN 'insert' ELSE 'update' END AND h.active=m.active AND h.actor=m.actor AND h.reason=m.reason AND h.policy_version=m.policy_version AND h.occurred_at=m.changed_at),
	 length(CAST(s.authority_metadata AS BLOB))+length(CAST(s.core_id AS BLOB))+length(CAST(s.authority_digest AS BLOB))
	 FROM atom_memberships m JOIN atoms a ON a.id=m.atom_id AND a.authorization_model='scope-policy-v1' JOIN events e ON e.atom_id=a.id AND e.atom_revision=1 JOIN solo_historical_authority s ON s.image_kind='event' AND s.image_id=e.id AND s.atom_id=a.id AND s.atom_revision=1 WHERE m.rowid=?`, row).Scan(&atom, &scope, &revision, &active, &changed, &created, &event, &exact, &sealBytes)
	if err != nil {
		return false, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "membership lacks its canonical founding witness"))
	}
	if domain.ValidateSoloID(atom) != nil || revision < 1 || (active != 0 && active != 1) || changed < created || !exact {
		return false, domain.Fail("not_available", "membership canonical audit head differs")
	}
	// Account for repeated identity strings in the seal reader's bounded query.
	if sealBytes < 0 || size+sealBytes+int64(len(atom)+len(event))+1024 > 65536 {
		return false, domain.Fail("backpressure", "membership authority exceeds its metadata budget")
	}
	proof := withSoloHistoricalReadMemo(withSoloAuthoritySnapshot(work, g.store, g.lease.tx))
	a, err := g.store.soloHistoricalAuthority(proof, g.lease.tx, "event", event, atom, 1)
	if err != nil {
		return false, err
	}
	founding := false
	for _, object := range a.Objects {
		if object.ID == atom {
			for _, membership := range object.Memberships {
				if membership.Scope == scope && membership.Revision == 1 {
					founding = true
				}
			}
		}
	}
	if founding && revision == 1 && (active != 1 || changed != created) {
		return false, domain.Fail("not_available", "founding membership differs from creation authority")
	}
	expiry, err := g.store.soloHistoricalReadAuthority(proof, g.lease.tx, g.owner, a, "get", "history")
	if err != nil {
		return false, err
	}
	if err = g.lease.narrowExpiry(expiry); err != nil {
		return false, err
	}
	// Object admission may select another active scope. The membership's own
	// destination additionally needs current get/history before audit payloads.
	snapshot, _, err := g.store.authorizationSnapshot(proof, g.lease.tx)
	if err != nil {
		return false, err
	}
	for _, operation := range []string{"get", "history"} {
		now := soloAuthorityNow(proof)
		decision, err := soloResolve(proof, snapshot, soloVariantCurrent, g.owner.principal, &g.owner.selector, operation, now, g.owner.kind == "client")
		if err != nil {
			return false, err
		}
		if _, allowed := decision.Grants[scope]; !allowed {
			return false, domain.Fail("not_available", "membership destination is unavailable")
		}
		if err = g.lease.narrowExpiry(decision.ExpiresAt); err != nil {
			return false, err
		}
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	if err = c.encode([]any{row, atom, scope, revision, active, changed, a}); err != nil {
		return false, err
	}
	c.pending = &soloMembershipChain{row: row, atom: atom, scope: scope, revision: revision, next: 1, created: created, founding: founding}
	return false, c.fence(work)
}

func (c *soloIntegrityMembershipCursor) audit(ctx context.Context) error {
	g, p := c.guard, c.pending
	var size int64
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(action AS BLOB))+length(CAST(actor AS BLOB))+length(CAST(reason AS BLOB))+length(CAST(policy_version AS BLOB)) FROM membership_events WHERE atom_id=? AND scope_id=? AND revision=?`, p.atom, p.scope, p.next).Scan(&size); err != nil {
		return soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "membership audit revision is missing"))
	}
	if size < 0 || size+int64(len(p.atom)+len(p.scope))+1024 > 65536 {
		return domain.Fail("backpressure", "membership audit exceeds metadata budget")
	}
	var action, actor, reason, policy string
	var active, occurred int64
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT action,active,actor,reason,policy_version,occurred_at FROM membership_events WHERE atom_id=? AND scope_id=? AND revision=?`, p.atom, p.scope, p.next).Scan(&action, &active, &actor, &reason, &policy, &occurred); err != nil {
		return err
	}
	want := "update"
	if p.next == 1 {
		want = "insert"
	}
	if action != want || (active != 0 && active != 1) || (p.next == 1 && active != 1) || actor == "" || reason == "" || policy != scopepolicy.Version || occurred < p.created || (p.next == 1 && p.founding && occurred != p.created) || (p.next > 1 && occurred < p.previous) {
		return domain.Fail("not_available", "membership audit transition is invalid")
	}
	if err := c.encode([]any{p.atom, p.scope, p.next, action, active, actor, reason, policy, occurred}); err != nil {
		return err
	}
	c.history++
	p.previous, p.next = occurred, p.next+1
	if p.next > p.revision {
		c.first, c.last = false, p.row
		c.rows++
		c.pending = nil
	}
	return c.fence(ctx)
}

func (c *soloIntegrityMembershipCursor) encode(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw)+1 > 65536 {
		return domain.Fail("backpressure", "membership proof exceeds metadata budget")
	}
	_, err = c.guard.digest.Write(append(raw, '\n'))
	return err
}

func (c *soloIntegrityMembershipCursor) Finalize(ctx context.Context) (result soloIntegrityContentMembership, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityMembershipCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentMembership, err error) {
	if c == nil || c.guard == nil {
		return result, domain.Fail("not_available", "membership cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentMembership{}
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	if !c.done {
		return result, domain.Fail("not_available", "membership inventory is incomplete")
	}
	g := c.guard
	return soloIntegrityContentMembership{Core: g.core, Schema: g.schema.Digest, AtomSources: c.sources.Digest, AtomCopies: c.copySources.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Memberships: c.rows, History: c.history}, nil
}
