package store

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type policyRevision struct {
	Revision int64
	Value    any
}

func policyEntries(c scopepolicy.Configuration) map[string]policyRevision {
	entries := map[string]policyRevision{}
	for _, v := range c.Bindings {
		entries["binding:"+v.Principal] = policyRevision{v.Revision, v}
	}
	for _, v := range c.Grants {
		entries["grant:"+v.ID] = policyRevision{v.Revision, v}
	}
	for _, v := range c.Denies {
		entries["deny:"+v.ID] = policyRevision{v.Revision, v}
	}
	for _, v := range c.Promotions {
		entries["promotion:"+v.ID] = policyRevision{v.Revision, v}
	}
	return entries
}

// ConfigureAuthorization is an internal owner-management persistence seam. The
// composed API authenticates the owner and applies WritePolicy to the full change.
// Revocation retains inactive entries, so removed/reused IDs cannot roll back a
// grant revision or silently rebind a retained promotion's source references.
func (s *Store) ConfigureAuthorization(ctx context.Context, c scopepolicy.ConfigurationChange, admission scopepolicy.Admission) (int64, error) {
	s.authority.Lock()
	defer s.authority.Unlock()
	if !scopepolicy.Text(c.Actor) || !scopepolicy.Text(c.Reason) || c.ExpectedRevision < 1 {
		return 0, domain.Invalid("owner actor, evidence and configuration revision are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	snapshot, revision, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return 0, err
	}
	if revision != c.ExpectedRevision {
		return 0, domain.Fail("conflict", "authorization configuration changed")
	}
	if len(c.RegisterScopes) > scopepolicy.MaxEntries {
		return 0, domain.Invalid("too many scopes")
	}
	seen := map[string]bool{}
	for _, scope := range c.RegisterScopes {
		if !scopepolicy.ScopeID(scope) || seen[scope] {
			return 0, domain.Invalid("invalid registered scope")
		}
		seen[scope] = true
		snapshot.Scopes[scope] = true
	}
	oldEntries := policyEntries(snapshot.Policy)
	// Sealing must not mutate the caller's configuration backing array.
	c.Policy.Promotions = slices.Clone(c.Policy.Promotions)
	// Only a newly issued/revised promotion is sealed. Retained stale promotions
	// remain auditable, but evaluation will refuse their expired/revoked evidence.
	for i := range c.Policy.Promotions {
		p := &c.Policy.Promotions[i]
		old, exists := oldEntries["promotion:"+p.ID]
		if exists && reflect.DeepEqual(old.Value, *p) {
			continue
		}
		if p.Actor != c.Actor {
			return 0, domain.Fail("policy_rejected", "promotion actor must be the authenticated issuing owner")
		}
		// Revocation must remain possible after source erasure/version changes.
		// The retained fingerprint remains historical evidence, never live authority.
		if !p.Active && exists {
			continue
		}
		fingerprint, e := snapshot.SourceFingerprint(p.ObjectID)
		if e != nil {
			return 0, e
		}
		if p.SourceFingerprint != "" && p.SourceFingerprint != fingerprint {
			return 0, domain.Fail("policy_rejected", "promotion source version changed")
		}
		p.SourceFingerprint = fingerprint
	}
	if err = c.Policy.Validate(snapshot.Scopes); err != nil {
		return 0, err
	}
	newEntries := policyEntries(c.Policy)
	for key, old := range oldEntries {
		next, exists := newEntries[key]
		if !exists {
			return 0, domain.Invalid("policy entries must be retained; revoke or mark identity ambiguous")
		}
		if reflect.DeepEqual(old.Value, next.Value) {
			continue
		}
		if next.Revision != old.Revision+1 {
			return 0, domain.Fail("conflict", "policy entry revision must advance exactly once")
		}
	}
	for key, next := range newEntries {
		if _, exists := oldEntries[key]; !exists && next.Revision != 1 {
			return 0, domain.Invalid("initial policy entry revision must be one")
		}
	}
	snapshot.Policy = c.Policy
	now := time.Now().UTC()
	for _, p := range c.Policy.Promotions {
		old, exists := oldEntries["promotion:"+p.ID]
		if !p.Active || exists && reflect.DeepEqual(old.Value, p) {
			continue
		}
		if err = snapshot.ValidatePromotion(p, now); err != nil {
			return 0, err
		}
	}
	payload, err := json.Marshal(c.Policy)
	if err != nil || len(payload) > 65536 {
		return 0, domain.Invalid("policy configuration exceeds bound")
	}
	// Configuration and its immutable audit carry the same sealed policy, actor,
	// reason, next revision and timestamp. New scopes remain in memory until admit.
	if err = admitAuthorization(ctx, admission, struct {
		Change    scopepolicy.ConfigurationChange `json:"change"`
		Revision  int64                           `json:"revision"`
		ChangedAt int64                           `json:"changed_at"`
	}{c, revision + 1, now.UnixMicro()}); err != nil {
		return 0, err
	}
	projection, err := prepareAuthorizationPolicyScope(ctx, tx, admission, revision, string(payload), c.Policy)
	if err != nil {
		return 0, err
	}
	for _, scope := range c.RegisterScopes {
		family, local, _ := strings.Cut(scope, ":")
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO scope_registry(scope_id,family,local_id) VALUES(?,?,?)", scope, family, local); err != nil {
			return 0, err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE authorization_config SET revision=revision+1,configuration=?,actor=?,reason=?,changed_at=? WHERE singleton=1 AND revision=?`, string(payload), c.Actor, c.Reason, now.UnixMicro(), revision)
	if err != nil {
		return 0, err
	}
	native, err := projection.native(revision + 1)
	if err != nil {
		return 0, err
	}
	if err = projection.sync(revision+1, native); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return revision + 1, nil
}
