package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// reviseValueSoloUsing enrolls an authenticated original revision in the same
// caller-owned transaction as its canonical value, event and complete receipt.
func (a *authorizedAccess) reviseValueSoloUsing(ctx context.Context, tx *sql.Tx, request domain.ValueRevision, eventID string, binding soloIntakeAdmission, admission scopepolicy.Admission) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	var err error
	request, err = domain.NormalizeValueRevision(request)
	if err != nil {
		return zero, err
	}
	if domain.ValidateSoloID(eventID) != nil || admission == nil {
		return zero, domain.Invalid("value Solo requires original event and admission")
	}
	if err = binding.prepare(ctx, a.store, tx); err != nil {
		return zero, err
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if a.decision.Principal != binding.principal || a.decision.Operation != "write" {
		return zero, domain.Fail("policy_rejected", "value Solo writer authority differs")
	}
	var decision scopepolicy.Decision
	if binding.kind == "client" {
		decision, err = a.snapshot.ResolveProjectOnly(binding.principal, &binding.selector, "write", time.Now().UTC())
	} else {
		decision, err = a.snapshot.Resolve(binding.principal, &binding.selector, "write", time.Now().UTC())
	}
	if err != nil {
		return zero, err
	}
	if a.decision.ExpiresAt.Before(decision.ExpiresAt) {
		decision.ExpiresAt = a.decision.ExpiresAt
	}
	writer := a.clone()
	writer.decision = decision
	a = writer
	// Retaining the prior image includes the object's entire dependency closure.
	sourcesRequest := scopepolicy.Creation{Dependencies: []scopepolicy.Source{{ID: request.ObjectID, Revision: request.ExpectedRevision}}}
	original := binding
	checking := a
	revised := false
	fence := func() error {
		if err := checking.currentUsing(ctx, tx); err != nil {
			return err
		}
		fresh := original
		if !revised {
			if err := fresh.prepare(ctx, a.store, tx); err != nil {
				return err
			}
			if fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || fresh.epoch != original.epoch || fresh.grant.ID != original.grant.ID || fresh.grant.Revision != original.grant.Revision {
				return domain.Fail("policy_rejected", "value Solo original authority changed")
			}
		} else {
			// The only permitted epoch change is the exact single atom-update delta
			// of this writer. Never renew a credential or accept an arbitrary epoch.
			fresh.epoch = checking.decision.Epoch
			if original.kind == "client" {
				g, err := loadClientGrant(ctx, tx, original.grant.ID)
				if err != nil {
					return err
				}
				now := time.Now().UTC()
				if !reflect.DeepEqual(g, original.grant) || g.Revoked.Valid || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
					return domain.Fail("policy_rejected", "value Solo original client grant changed or expired")
				}
				decision, revision, err := a.store.clientScope(ctx, tx, g.Owner, g.Project, "operations", now)
				if err != nil {
					return err
				}
				if revision != g.PolicyRevision || decision.Epoch != fresh.epoch || !now.Before(decision.ExpiresAt) {
					return domain.Fail("policy_rejected", "value Solo project authority changed")
				}
			}
			for _, op := range []string{"get", "write"} {
				allowed, err := stateAuthority(ctx, tx, a.store, original.principal, original.selector.CurrentProject, op, time.Now().UTC())
				if err != nil {
					return err
				}
				if !allowed {
					return domain.Fail("policy_rejected", "value Solo project authority unavailable")
				}
			}
		}
		// Re-resolve source reads too: write and read leases need not expire together.
		sourceAccess := checking.clone()
		checkedSources := sourcesRequest
		if revised {
			snapshot, _, err := a.store.authorizationSnapshot(ctx, tx)
			if err != nil {
				return err
			}
			sourceAccess.snapshot = snapshot
			checkedSources.Dependencies = []scopepolicy.Source{{ID: request.ObjectID, Revision: request.ExpectedRevision + 1}}
		}
		_, err := sourceAccess.soloCreationSources(ctx, tx, checkedSources, fresh, nil)
		return err
	}
	guarded := scopepolicy.Admission(func(ctx context.Context, raw json.RawMessage) error {
		if err := fence(); err != nil {
			return err
		}
		if err := admitAuthorization(ctx, admission, raw); err != nil {
			return err
		}
		return fence()
	})

	sources, err := a.soloCreationSources(ctx, tx, sourcesRequest, binding, admission)
	if err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	before, err := a.store.readSoloAtomImage(ctx, tx, request.ObjectID)
	if err != nil {
		return zero, err
	}
	if !before.Present || before.Atom.Revision != request.ExpectedRevision {
		return zero, domain.Fail("conflict", "value Solo revision changed")
	}
	kind := "atom"
	if before.Atom.Kind == "relationship" {
		kind = "relation"
	}
	ref, err := soloApplyTarget(ctx, tx, domain.SoloTarget{Kind: kind, ID: request.ObjectID}, guarded)
	if err != nil {
		return zero, err
	}
	// The request and resulting copies retain new value material as well as the
	// prior source image. Privacy tracks both revisions; support stays original.
	sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: request.ExpectedRevision + 1, Role: "privacy"})
	work, err := enrollSoloDirect(ctx, a.store, tx, binding, eventID, request, sources, guarded)
	if err != nil {
		return zero, err
	}
	postMutation := func() error {
		post := a.clone()
		post.decision.Epoch = original.epoch + 1
		checking, revised = post, true
		return fence()
	}
	receipt, err := a.store.reviseValueUsing(ctx, tx, binding.principal, a.decision, request, eventID, guarded, postMutation)
	if err != nil {
		return zero, err
	}
	if receipt.ObjectID != request.ObjectID || receipt.Revision != request.ExpectedRevision+1 {
		return zero, domain.Fail("integrity_failure", "value Solo unexpected canonical receipt")
	}
	// The source closure remains the original exact revision. Its retained before
	// image was checked before mutation; post fences must check current read access
	// without requiring the target's obsolete revision to remain the current head.
	after, err := a.store.readSoloAtomImage(ctx, tx, request.ObjectID)
	if err != nil {
		return zero, err
	}
	if !after.Present || after.Atom.Revision != receipt.Revision {
		return zero, domain.Fail("integrity_failure", "value Solo canonical revision unavailable")
	}
	fields, err := soloAtomFields(before, after)
	if err != nil {
		return zero, err
	}
	m := soloApplyContext{AdmissionID: work.AdmissionID, SessionID: work.SessionID, Core: a.store.identity, Principal: binding.principal, Project: binding.selector.CurrentProject, WorkDigest: work.Digest, OriginKind: "direct", OriginID: eventID, Consumer: "direct", Epoch: binding.epoch, OriginRevision: 1, Admission: admission, Fence: fence}
	at := time.Now().UTC()
	if err = recordSoloApplyEffect(ctx, tx, m, "field", ref, receipt.Revision, fields, before, after, sources, at); err != nil {
		return zero, err
	}
	if err = completeSoloApply(ctx, tx, m, receipt, sources, at); err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return receipt, nil
}
