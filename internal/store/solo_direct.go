package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A direct writer enrolls its original act in its canonical mutation transaction.
// The caller resolves exact source authority before supplying source references.
// Neither an Atom.SessionID nor a caller's presentation label supplies a binding.
type soloDirectWork struct {
	AdmissionID string
	SessionID   string
	OriginID    string
	Digest      string
	At          int64
	Binding     soloIntakeAdmission
}

// Direct origin payloads carry the exact retained source closure, not merely
// request-side labels. Validate every copied object under fresh read authority.
func (a *authorizedAccess) soloCreationSources(ctx context.Context, tx *sql.Tx, c scopepolicy.Creation, binding soloIntakeAdmission, admission scopepolicy.Admission) ([]soloPayloadSource, error) {
	if err := a.currentUsing(ctx, tx); err != nil {
		return nil, err
	}
	if binding.principal != a.decision.Principal || binding.epoch != a.decision.Epoch {
		return nil, domain.Fail("policy_rejected", "direct Solo creation authority differs")
	}
	if len(c.Sources) > 0 && len(c.Dependencies) > 0 {
		return nil, domain.Invalid("use one bounded dependency input form")
	}
	inputs := slices.Clone(c.Dependencies)
	for _, id := range c.Sources {
		inputs = append(inputs, scopepolicy.Source{ID: id, Revision: a.snapshot.Objects[id].Revision})
	}
	if _, err := a.snapshot.ResolveDependencies(inputs, c.Endpoints); err != nil {
		return nil, err
	}
	for _, id := range c.Endpoints {
		inputs = append(inputs, scopepolicy.Source{ID: id, Revision: a.snapshot.Objects[id].Revision})
	}
	var read scopepolicy.Decision
	var err error
	if binding.kind == "client" {
		read, err = a.snapshot.ResolveProjectOnly(binding.principal, &binding.selector, "get", time.Now().UTC())
	} else {
		read, err = a.snapshot.Resolve(binding.principal, &binding.selector, "get", time.Now().UTC())
	}
	if err != nil {
		return nil, err
	}
	seen := map[string]int64{}
	roles := map[string]bool{}
	for i := 0; i < len(inputs); i++ {
		source := inputs[i]
		object, ok := a.snapshot.Objects[source.ID]
		if !ok || object.Revision != source.Revision {
			return nil, domain.Fail("policy_rejected", "direct Solo source revision is unavailable")
		}
		if _, ok = read.Permissions[source.ID]; !ok {
			return nil, domain.Fail("policy_rejected", "direct Solo source read authority is unavailable")
		}
		// Reference-only evidence restricts disclosure without claiming support.
		wasSupport := roles[source.ID]
		roles[source.ID] = wasSupport || source.Role != "reference-only"
		if revision, visited := seen[source.ID]; visited {
			if revision != source.Revision {
				return nil, domain.Fail("integrity_failure", "direct Solo source closure revisions differ")
			}
			if wasSupport || !roles[source.ID] {
				continue
			}
		}
		seen[source.ID] = source.Revision
		if len(seen) > 255 {
			return nil, domain.Invalid("direct Solo source closure exceeds bound")
		}
		for _, inherited := range object.Guard.Sources {
			if !roles[source.ID] {
				inherited.Role = "reference-only"
			}
			inputs = append(inputs, inherited)
		}
		for _, id := range object.Guard.Endpoints {
			role := ""
			if !roles[source.ID] {
				role = "reference-only"
			}
			inputs = append(inputs, scopepolicy.Source{ID: id, Revision: a.snapshot.Objects[id].Revision, Role: role})
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var sources []soloPayloadSource
	for _, id := range ids {
		image, err := a.store.readSoloAtomImage(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if !image.Present || image.Atom.Revision != seen[id] {
			return nil, domain.Fail("policy_rejected", "direct Solo retained source differs")
		}
		kind := "atom"
		if image.Atom.Kind == "relationship" {
			kind = "relation"
		}
		ref, err := soloApplyTarget(ctx, tx, domain.SoloTarget{Kind: kind, ID: id}, admission)
		if err != nil {
			return nil, err
		}
		sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: seen[id], Role: "privacy"})
		if roles[id] {
			sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: seen[id], Role: "support"})
		}
	}
	slices.SortFunc(sources, compareSoloPayloadSource)
	return slices.Compact(sources), nil
}

// createSoloUsing is the enrolled variant of the canonical writer. Its caller
// owns the authority lock and transaction; enrollment and completion never commit
// independently of the object. Only a trusted session binding may select it.
func (a *authorizedAccess) createSoloUsing(ctx context.Context, tx *sql.Tx, c scopepolicy.Creation, binding soloIntakeAdmission, admission scopepolicy.Admission) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	if err := binding.prepare(ctx, a.store, tx); err != nil {
		return zero, err
	}
	if err := a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	operation := "write"
	if len(c.Endpoints) > 0 {
		operation = "relation_write"
	}
	if a.decision.Principal != binding.principal || a.decision.Operation != operation {
		return zero, domain.Fail("policy_rejected", "direct Solo writer authority differs")
	}
	// Resolve the writer from the trusted session scope; an owner's broader
	// decision must never extend a client's single-project operations grant.
	var decision scopepolicy.Decision
	var err error
	if binding.kind == "client" {
		decision, err = a.snapshot.ResolveProjectOnly(binding.principal, &binding.selector, operation, time.Now().UTC())
	} else {
		decision, err = a.snapshot.Resolve(binding.principal, &binding.selector, operation, time.Now().UTC())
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
	original := binding
	checking := a
	created := false
	fence := func() error {
		if err := checking.currentUsing(ctx, tx); err != nil {
			return err
		}
		fresh := original
		if !created {
			if err := fresh.prepare(ctx, a.store, tx); err != nil {
				return err
			}
			if fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || fresh.epoch != original.epoch || fresh.grant.ID != original.grant.ID || fresh.grant.Revision != original.grant.Revision {
				return domain.Fail("policy_rejected", "direct Solo original authority changed")
			}
		} else {
			// The only permitted epoch change is the exact guard/membership delta
			// of this writer. Never renew a credential or accept an arbitrary epoch.
			fresh.epoch = checking.decision.Epoch
			if original.kind == "client" {
				g, err := loadClientGrant(ctx, tx, original.grant.ID)
				if err != nil {
					return err
				}
				now := time.Now().UTC()
				if !reflect.DeepEqual(g, original.grant) || g.Revoked.Valid || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
					return domain.Fail("policy_rejected", "direct Solo original client grant changed or expired")
				}
				decision, revision, err := a.store.clientScope(ctx, tx, g.Owner, g.Project, "operations", now)
				if err != nil {
					return err
				}
				if revision != g.PolicyRevision || decision.Epoch != fresh.epoch || !now.Before(decision.ExpiresAt) {
					return domain.Fail("policy_rejected", "direct Solo project authority changed")
				}
			}
			for _, op := range []string{"get", "write"} {
				allowed, err := stateAuthority(ctx, tx, a.store, original.principal, original.selector.CurrentProject, op, time.Now().UTC())
				if err != nil {
					return err
				}
				if !allowed {
					return domain.Fail("policy_rejected", "direct Solo project authority unavailable")
				}
			}
		}
		// Re-resolve source reads too: write and read leases need not expire together.
		_, err := checking.soloCreationSources(ctx, tx, c, fresh, nil)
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
	// Register source targets under WritePolicy before subsequent fences resolve
	// them. The closure resolver is read-only once these targets exist.
	sources, err := a.soloCreationSources(ctx, tx, c, binding, admission)
	if err != nil {
		return zero, err
	}
	kind, effect := "atom", "create"
	if len(c.Endpoints) > 0 {
		kind, effect = "relation", "edge"
	}
	// The original act already contains the new content. Its privacy closure
	// must include the destination even before the canonical row is inserted.
	ref, err := soloApplyTarget(ctx, tx, domain.SoloTarget{Kind: kind, ID: c.Atom.ID}, guarded)
	if err != nil {
		return zero, err
	}
	sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: 1, Role: "privacy"})
	slices.SortFunc(sources, compareSoloPayloadSource)
	sources = slices.Compact(sources)
	work, err := enrollSoloDirect(ctx, a.store, tx, binding, c.EventID, c, sources, guarded)
	if err != nil {
		return zero, err
	}
	postMutation := func() error {
		post := a.clone()
		post.decision.Epoch = original.epoch + 1 + int64(len(c.Memberships))
		checking, created = post, true
		return fence()
	}
	receipt, err := a.createUsing(ctx, tx, c, guarded, nil, postMutation)
	if err != nil {
		return zero, err
	}
	after, err := a.store.readSoloAtomImage(ctx, tx, receipt.ObjectID)
	if err != nil {
		return zero, err
	}
	if !after.Present || after.Atom.Revision != receipt.Revision {
		return zero, domain.Fail("integrity_failure", "direct Solo canonical creation is unavailable")
	}
	m := soloApplyContext{AdmissionID: work.AdmissionID, SessionID: work.SessionID, Core: a.store.identity, Principal: binding.principal, Project: binding.selector.CurrentProject, WorkDigest: work.Digest, OriginKind: "direct", OriginID: c.EventID, Consumer: "direct", Epoch: binding.epoch, OriginRevision: 1, Admission: admission, Fence: fence}
	before := soloAtomImage{}
	fields, err := soloAtomFields(before, after)
	if err != nil {
		return zero, err
	}
	at := time.Now().UTC()
	if err = recordSoloApplyEffect(ctx, tx, m, effect, ref, receipt.Revision, fields, before, after, sources, at); err != nil {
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

func enrollSoloDirect(ctx context.Context, s *Store, tx *sql.Tx, binding soloIntakeAdmission, originID string, value any, sources []soloPayloadSource, admission scopepolicy.Admission) (soloDirectWork, error) {
	var zero soloDirectWork
	if domain.ValidateSoloID(originID) != nil || domain.ValidateSoloID(binding.id) != nil {
		return zero, domain.Invalid("direct Solo work requires an exact original act and registry handle")
	}
	if err := binding.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	at := time.Now().UTC().UnixMicro()
	payload, err := newSoloSourcedPayload(s.identity, binding.principal, binding.selector.CurrentProject, binding.epoch, at, struct {
		Kind     string `json:"kind"`
		OriginID string `json:"origin_id"`
		Act      any    `json:"act"`
	}{"direct", originID, value}, sources)
	if err != nil {
		return zero, err
	}
	id, err := newIntakeID()
	if err != nil {
		return zero, err
	}
	encoded, err := json.Marshal([]string{"solo-direct-work/v1", originID, payload.Digest, "direct"})
	if err != nil {
		return zero, err
	}
	work := soloDigest(encoded)
	roots := []soloConsumerRoot{{Consumer: "direct", Digest: work}}
	encoded, err = json.Marshal(roots)
	if err != nil {
		return zero, err
	}
	digest := soloDigest(encoded)
	var ordinal int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0)+1 FROM solo_session_admissions WHERE session_id=?`, binding.id).Scan(&ordinal); err != nil {
		return zero, err
	}
	var grantID, grantRevision any
	if binding.kind == "client" {
		grantID, grantRevision = binding.grant.ID, binding.grant.Revision
	}
	metadata := map[string]any{"admission_id": id, "session_id": binding.id, "ordinal": ordinal, "origin_kind": "direct", "origin_id": originID, "origin_payload_id": payload.ID, "grant_id": grantID, "grant_revision": grantRevision, "policy_epoch": binding.epoch, "source_scope": binding.selector.CurrentProject, "admitted_at": at, "consumers_digest": digest, "root_consumers": roots, "root_consumer_count": 1}
	if err = admitAuthorization(ctx, admission, payload); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, admission, metadata); err != nil {
		return zero, err
	}
	// WritePolicy may consume the credential's remaining lifetime. Re-resolve the
	// original binding before publishing any enrollment metadata.
	before := binding
	if err = binding.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	if before.epoch != binding.epoch || before.principal != binding.principal || before.kind != binding.kind || before.binding != binding.binding || before.grant.ID != binding.grant.ID || before.grant.Revision != binding.grant.Revision {
		return zero, domain.Fail("policy_rejected", "direct Solo authority changed during admission")
	}
	if err = insertSoloPayload(ctx, tx, payload); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_admissions(admission_id,session_id,ordinal,origin_kind,origin_id,origin_payload_id,grant_id,grant_revision,policy_epoch,source_scope,admitted_at,consumers_digest) VALUES(?,?,?,'direct',?,?,?,?,?,?,?,?)`, id, binding.id, ordinal, originID, payload.ID, grantID, grantRevision, binding.epoch, binding.selector.CurrentProject, at, digest); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_consumers(admission_id,consumer,parent_consumer,work_digest) VALUES(?,'direct',NULL,?)`, id, work); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_admission_seals(admission_id,root_consumer_count,consumers_digest) VALUES(?,1,?)`, id, digest); err != nil {
		return zero, err
	}
	return soloDirectWork{id, binding.id, originID, work, at, binding}, nil
}
