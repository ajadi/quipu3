package store

import (
	"context"
	"errors"
	"sort"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	cutoverAuthorityFormat    = 1
	cutoverAuthorityMaxGrants = 64
	// This is separate administrative migration authority, never a serving
	// grant or permission inferred from ownership/adoption acknowledgements.
	// It covers original content, hidden provenance, events, policy/audit,
	// vector receipts and their mapped destination, including configuration.
	cutoverAuthorityMaterial = "raw-cutover-material-v1"
)

var errCutoverAuthority = errors.New("current cutover owner and source-use authority is required")

// The binding is produced by trusted composition from verified source paths,
// physical identities and snapshot receipts before inventory, or the complete
// frozen journal manifest afterwards. Request JSON must never supply authority.
// Inventory uses its own binding: a later manifest grant does not authorize an
// earlier raw read and an inventory grant cannot authorize target mutation.
type cutoverAuthorityRequest struct {
	Operation     string
	BindingDigest string
}

type cutoverAuthorityGrant struct {
	ID            string
	Principal     string
	Operation     string
	BindingDigest string
	Material      string
	IssuedAt      int64
	ExpiresAt     int64
	Active        bool
}

type cutoverAuthorityPolicy struct {
	Format   int
	Revision int64
	Grants   []cutoverAuthorityGrant
}

// A trusted adapter verifies OS/session credentials and reads the CURRENT
// administrator-issued migration policy. It holds the authority mutation fence
// throughout use, not only while copying policy. Every call, including recovery,
// must reload revocation state. It must call use once, synchronously, propagate
// its error, and never derive this policy from the request or journal.
// The private interface is not itself a local credential/policy-file adapter.
type cutoverAuthoritySource interface {
	WithCurrent(context.Context, func(string, cutoverAuthorityPolicy) error) error
}

type cutoverAuthorityReceipt struct {
	Principal      string
	GrantID        string
	PolicyRevision int64
}

// The digest covers every frozen source byte receipt and inventory fingerprint,
// the chosen target identity/paths, and all decision/configuration plan digests.
// A schema-valid manifest remains a proposal until the caller verifies it against
// the actual files; hashing it does not establish that filesystem proof.
func cutoverManifestAuthorityRequest(action cutoverJournalAction, manifest cutoverJournalManifest) (cutoverAuthorityRequest, error) {
	if !cutoverAuthorityOperation(string(action)) || string(action) == "inventory" || len(manifest.Sources) > cutoverFenceMaxSources || len(manifest.ConfigPaths) > 16 {
		return cutoverAuthorityRequest{}, errCutoverAuthority
	}
	spec := cutoverJournalSpec{TargetPath: manifest.TargetPath, ConfigPaths: append([]string(nil), manifest.ConfigPaths...)}
	sort.Strings(spec.ConfigPaths)
	for _, source := range manifest.Sources {
		spec.SourcePaths = append(spec.SourcePaths, source.Source.Path)
	}
	if validateCutoverJournalManifest(manifest, spec) != nil {
		return cutoverAuthorityRequest{}, errCutoverAuthority
	}
	digest, err := cutoverPlanHash(struct {
		Purpose  string
		Manifest cutoverJournalManifest
	}{"quipu-cutover-authority-manifest-v1", manifest})
	if err != nil {
		return cutoverAuthorityRequest{}, errCutoverAuthority
	}
	return cutoverAuthorityRequest{string(action), digest}, nil
}

// No reusable authority handle escapes. The action must stay within both the
// provider's policy fence and the passed context deadline. Receipts are audit
// attribution only; they never authorize another action or resume a run.
func withCutoverAuthority(ctx context.Context, source cutoverAuthoritySource, request cutoverAuthorityRequest, use func(context.Context, cutoverAuthorityReceipt) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if source == nil || use == nil || !cutoverAuthorityOperation(request.Operation) || !cutoverHashValid(request.BindingDigest) {
		return errCutoverAuthority
	}
	var called, active, repeated atomic.Bool
	active.Store(true)
	defer active.Store(false)
	var outcome error
	err := source.WithCurrent(ctx, func(principal string, policy cutoverAuthorityPolicy) error {
		if !active.Load() || !called.CompareAndSwap(false, true) {
			repeated.Store(true)
			return errCutoverAuthority
		}
		outcome = func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !scopepolicy.Text(principal) || policy.Format != cutoverAuthorityFormat || policy.Revision < 1 || len(policy.Grants) > cutoverAuthorityMaxGrants {
				return errCutoverAuthority
			}
			// Freeze every bounded scalar before invoking the action. Mutating
			// caller-owned slices cannot alter the selected grant afterwards.
			grants := append([]cutoverAuthorityGrant(nil), policy.Grants...)
			seen := make(map[string]bool, len(grants))
			var selected *cutoverAuthorityGrant
			now := time.Now()
			for i := range grants {
				grant := &grants[i]
				if !canonicalCutoverID(grant.ID) || seen[grant.ID] || !scopepolicy.Text(grant.Principal) ||
					!cutoverAuthorityOperation(grant.Operation) || !cutoverHashValid(grant.BindingDigest) || grant.Material != cutoverAuthorityMaterial ||
					grant.IssuedAt <= 0 || grant.ExpiresAt <= grant.IssuedAt {
					return errCutoverAuthority
				}
				seen[grant.ID] = true
				if !grant.Active || grant.Principal != principal || grant.Operation != request.Operation || grant.BindingDigest != request.BindingDigest ||
					now.Before(time.Unix(grant.IssuedAt, 0)) || !now.Before(time.Unix(grant.ExpiresAt, 0)) {
					continue
				}
				if selected != nil {
					return errCutoverAuthority
				}
				selected = grant
			}
			if selected == nil {
				return errCutoverAuthority
			}
			deadline := now.Add(60 * time.Second)
			if expiry := time.Unix(selected.ExpiresAt, 0); expiry.Before(deadline) {
				deadline = expiry
			}
			actionCtx, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			if err := actionCtx.Err(); err != nil {
				return err
			}
			if err := use(actionCtx, cutoverAuthorityReceipt{principal, selected.ID, policy.Revision}); err != nil {
				return err
			}
			return actionCtx.Err()
		}()
		return outcome
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if outcome != nil {
		return outcome
	}
	if err != nil || !called.Load() || repeated.Load() {
		// Credential/provider failures can contain protected source metadata.
		return errCutoverAuthority
	}
	return nil
}

func cutoverAuthorityOperation(operation string) bool {
	switch operation {
	case "inventory", string(cutoverJournalBegin), string(cutoverJournalFence), string(cutoverJournalRollback),
		string(cutoverJournalBootstrap), string(cutoverJournalImport), string(cutoverJournalConfig), string(cutoverJournalFinish):
		return true
	default:
		return false
	}
}
