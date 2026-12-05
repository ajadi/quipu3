package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/store"
)

// Owner bootstrap of solo-serve (TASK-144, 144a): the local OS owner is bound
// to the historical owner scope user:<core_id>, which every M1 global atom is
// a member of, and holds every owner operation on that scope and on each
// registered project and domain scope. It runs on every start and writes only
// what is missing, so a bootstrapped store keeps its revision and its policy
// epoch (a running integrity job is bound to that epoch).

const ownerBootstrapReason = "solo-serve local owner bootstrap"

// ownerBootstrapSealOverhead covers the store's sealing wrapper around the
// admitted change: {"change":…,"revision":…,"changed_at":…}.
const ownerBootstrapSealOverhead = 128

// ownerGrantExpiry is the largest instant the codebase accepts: grants must
// expire, and the local owner's authority is re-proved by the OS ownership
// check at every start, not by a renewal schedule.
var ownerGrantExpiry = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// ownerOperations are the grantable operations except membership_admin and
// promote, which no composed tool resolves and which need explicit owner
// evidence.
func ownerOperations() []string {
	var ops []string
	for _, op := range scopepolicy.Operations() {
		if op != "membership_admin" && op != "promote" {
			ops = append(ops, op)
		}
	}
	return ops
}

func ownerGrantID(principal, scope, operation string) string {
	sum := sha256.Sum256([]byte(principal + "|" + scope + "|" + operation))
	return "so:" + hex.EncodeToString(sum[:8])
}

func ownerBootstrapRefusal(reason string) error {
	return domain.Fail("not_available", "solo-serve cannot bootstrap the local owner: "+reason)
}

// planOwnerBootstrap returns the configuration change that completes the
// owner's binding and grants, or nil when nothing is missing. Other
// principals' entries are carried over unchanged. An inactive, expired or
// not-yet-valid owner grant is reissued as its next revision.
func planOwnerBootstrap(cfg scopepolicy.Configuration, scopes map[string]bool, revision int64, principal, core string, now time.Time) (*scopepolicy.ConfigurationChange, error) {
	if !scopepolicy.Text(principal) || core == "" || revision < 1 {
		return nil, domain.Invalid("owner bootstrap needs a principal, a Core and a configuration revision")
	}
	now = now.UTC().Truncate(time.Microsecond)
	userScope := "user:" + core
	if !scopepolicy.ScopeID(userScope) {
		return nil, ownerBootstrapRefusal("the Core identity is not a valid user scope")
	}
	policy := scopepolicy.Configuration{
		Version:    scopepolicy.Version,
		Bindings:   slices.Clone(cfg.Bindings),
		Grants:     slices.Clone(cfg.Grants),
		Denies:     slices.Clone(cfg.Denies),
		Promotions: slices.Clone(cfg.Promotions),
	}
	if cfg.Version != "" && cfg.Version != scopepolicy.Version {
		return nil, ownerBootstrapRefusal("the stored policy has an unknown version")
	}
	if policy.Bindings == nil {
		policy.Bindings = []scopepolicy.Binding{}
	}
	if policy.Grants == nil {
		policy.Grants = []scopepolicy.Grant{}
	}
	if policy.Denies == nil {
		policy.Denies = []scopepolicy.Deny{}
	}
	if policy.Promotions == nil {
		policy.Promotions = []scopepolicy.Promotion{}
	}
	changed := false
	var register []string
	if !scopes[userScope] {
		register = append(register, userScope)
	}
	bound := false
	for _, b := range policy.Bindings {
		if b.Principal != principal {
			continue
		}
		if b.Resolution != "bound" {
			return nil, ownerBootstrapRefusal("the local owner's binding is marked ambiguous")
		}
		if b.UserScope != userScope {
			return nil, ownerBootstrapRefusal("the local owner is bound to another identity scope " + b.UserScope)
		}
		bound = true
	}
	if !bound {
		policy.Bindings = append(policy.Bindings, scopepolicy.Binding{Principal: principal, UserScope: userScope, Resolution: "bound", Revision: 1})
		changed = true
	}
	targets := []string{userScope}
	for scope, present := range scopes {
		if present && (strings.HasPrefix(scope, "project:") || strings.HasPrefix(scope, "domain:")) {
			targets = append(targets, scope)
		}
	}
	sort.Strings(targets[1:])
	index := map[string]int{}
	for i, g := range policy.Grants {
		index[g.ID] = i
	}
	operations := ownerOperations()
	for _, scope := range targets {
		for _, op := range operations {
			id := ownerGrantID(principal, scope, op)
			want := scopepolicy.Grant{ID: id, Principal: principal, Scope: scope, Operation: op, PolicyVersion: scopepolicy.Version, Revision: 1, IssuedAt: now, ExpiresAt: ownerGrantExpiry, Active: true}
			i, exists := index[id]
			if !exists {
				policy.Grants = append(policy.Grants, want)
				changed = true
				continue
			}
			g := policy.Grants[i]
			if g.Principal != principal || g.Scope != scope || g.Operation != op {
				return nil, ownerBootstrapRefusal("grant " + id + " belongs to another entry")
			}
			if g.Active && g.PolicyVersion == scopepolicy.Version && !g.IssuedAt.After(now) && g.ExpiresAt.After(now) {
				continue
			}
			want.Revision = g.Revision + 1
			policy.Grants[i] = want
			changed = true
		}
	}
	if !changed && len(register) == 0 {
		return nil, nil
	}
	change := &scopepolicy.ConfigurationChange{ExpectedRevision: revision, RegisterScopes: register, Policy: policy, Actor: principal, Reason: ownerBootstrapReason}
	// WritePolicy admits the whole change, and the store seals it again with
	// its revision and time, both within the 64 KiB content bound.
	if payload, err := json.Marshal(change); err != nil || len(payload)+ownerBootstrapSealOverhead > domain.MaxContentBytes {
		return nil, ownerBootstrapRefusal("the owner grants for " + strconv.Itoa(len(targets)) + " scopes exceed the 64 KiB policy bound")
	}
	return change, nil
}

// bootstrapOwner reconciles the owner's authority through the authenticated,
// WritePolicy-admitted Configure path. A configuration that changed between
// the read and the write is re-planned once.
func bootstrapOwner(ctx context.Context, s *store.Store, service *api.AuthorizedService, principal string) error {
	return bootstrapOwnerWith(ctx, s, service.Configure, principal)
}

func bootstrapOwnerWith(ctx context.Context, s *store.Store, configure func(context.Context, scopepolicy.ConfigurationChange) (int64, error), principal string) error {
	for attempt := 0; ; attempt++ {
		cfg, scopes, revision, err := s.AuthorizationConfiguration(ctx)
		if err != nil {
			return err
		}
		change, err := planOwnerBootstrap(cfg, scopes, revision, principal, s.Identity(), time.Now())
		if err != nil || change == nil {
			return err
		}
		_, err = configure(ctx, *change)
		var e *domain.Error
		if attempt == 0 && errors.As(err, &e) && e.Code == "conflict" {
			continue
		}
		return err
	}
}
