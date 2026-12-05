package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This boundary reads only identity, policy and dependency metadata. The receipt
// mode is reserved for a caller that has already proved the exact erasure barrier;
// it authorizes retained receipt metadata, never the erased payload's content.
func (s *Store) soloPayloadReadAuthority(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, sources []soloRetainedSource, retainedErasureReceipt bool, operations ...string) (time.Time, error) {
	if len(operations) == 0 {
		operations = []string{"get"}
	}
	for _, operation := range operations {
		if operation != "get" && operation != "history" {
			return time.Time{}, domain.Invalid("unsupported payload read operation")
		}
	}
	// In a proof phase (soloHistoricalReadMemo) a payload without sources
	// has, for the same caller, the same answer as every other one, and the
	// phase's memo keeps it; a payload with sources is resolved over the
	// objects its answer depends on and no others.
	closure := false
	if !retainedErasureReceipt {
		memo, err := soloHistoricalReadMemoFor(ctx, s, tx)
		if err != nil {
			return time.Time{}, err
		}
		if memo != nil && len(sources) == 0 {
			return s.soloSourcelessPayloadAuthorityMemo(ctx, tx, owner, memo, sources, operations)
		}
		closure = memo != nil
	}
	return s.soloPayloadReadAuthorityOver(ctx, tx, owner, sources, retainedErasureReceipt, operations, closure)
}

// The plain form: operations are already validated.
func (s *Store) soloPayloadReadAuthorityPlain(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, sources []soloRetainedSource, retainedErasureReceipt bool, operations []string) (time.Time, error) {
	return s.soloPayloadReadAuthorityOver(ctx, tx, owner, sources, retainedErasureReceipt, operations, false)
}

// closure asks for the resolution over the contributors' closure alone
// (soloPayloadClosureSnapshot) where that is the same answer; otherwise, and
// always without it, every object of the snapshot is resolved.
func (s *Store) soloPayloadReadAuthorityOver(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, sources []soloRetainedSource, retainedErasureReceipt bool, operations []string, closure bool) (time.Time, error) {
	p, err := s.soloPayloadSeeds(ctx, tx, sources, retainedErasureReceipt)
	if err != nil {
		return time.Time{}, err
	}
	variant, err := soloVariantPayload(s, sources, retainedErasureReceipt)
	if err != nil {
		return time.Time{}, err
	}
	if err = p.validateAuthority(ctx); err != nil {
		return time.Time{}, err
	}
	if !retainedErasureReceipt {
		for subject := range p.subjects {
			if err = erasureIdentityAvailable(ctx, tx, subject.Kind, subject.ID); err != nil {
				return time.Time{}, err
			}
		}
	}
	now := soloAuthorityNow(ctx)
	required := make([]string, 0, len(p.authority))
	for id := range p.authority {
		required = append(required, id)
	}
	slices.Sort(required)
	snapshot := p.snapshot
	// The receipt mode is never asked for a closure; this function is the one
	// place that decides, so it says so itself.
	if closure && !retainedErasureReceipt && len(snapshot.Policy.Promotions) == 0 {
		if restricted, ok := soloPayloadClosureSnapshot(snapshot, required); ok {
			if variant, err = soloVariantPayloadClosure(s, sources); err != nil {
				return time.Time{}, err
			}
			snapshot = restricted
		}
	}
	var expires time.Time
	for _, operation := range operations {
		decision, err := soloResolve(ctx, snapshot, variant, owner.principal, &owner.selector, operation, now, owner.kind == "client", required...)
		if err != nil {
			return time.Time{}, err
		}
		for _, id := range required {
			// Requiring every contributor separately prevents a promotion of the
			// derived object from releasing inaccessible raw provenance.
			if !episodePermitted(snapshot, decision, snapshot.Objects[id]) {
				return time.Time{}, erasureNotFound()
			}
		}
		if !now.Before(decision.ExpiresAt) {
			return time.Time{}, context.DeadlineExceeded
		}
		if expires.IsZero() || decision.ExpiresAt.Before(expires) {
			expires = decision.ExpiresAt
		}
	}
	return expires, authorizationContextError(ctx)
}

// soloVariantPayload rebuilds the payload authority snapshot from the same
// retained sources, which the operation's detector proves unchanged.
func soloVariantPayload(s *Store, sources []soloRetainedSource, retainedErasureReceipt bool) (soloDecisionVariant, error) {
	raw, err := json.Marshal(sources)
	if err != nil {
		return soloDecisionVariant{}, erasureNotFound()
	}
	kept := slices.Clone(sources)
	return soloDecisionVariant{name: "payload\x00" + strconv.FormatBool(retainedErasureReceipt) + "\x00" + string(raw), rebuild: func(ctx context.Context, tx *sql.Tx, _ scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		p, err := s.soloPayloadSeeds(ctx, tx, kept, retainedErasureReceipt)
		return p.snapshot, err
	}}, nil
}

// soloVariantPayloadClosure is the payload authority snapshot restricted to
// its contributors' closure: what soloPayloadClosureSnapshot builds from the
// same retained sources. The rebuild starts from the sources' own objects,
// whose closure is the registered one: every endpoint and source, to any
// depth.
func soloVariantPayloadClosure(s *Store, sources []soloRetainedSource) (soloDecisionVariant, error) {
	raw, err := json.Marshal(sources)
	if err != nil {
		return soloDecisionVariant{}, erasureNotFound()
	}
	kept := slices.Clone(sources)
	return soloDecisionVariant{name: "payload-closure\x00" + string(raw), rebuild: func(ctx context.Context, tx *sql.Tx, _ scopepolicy.Snapshot) (scopepolicy.Snapshot, error) {
		p, err := s.soloPayloadSeeds(ctx, tx, kept, false)
		if err != nil {
			return scopepolicy.Snapshot{}, err
		}
		required := make([]string, 0, len(p.authority))
		for id := range p.authority {
			required = append(required, id)
		}
		slices.Sort(required)
		// A closure that can no longer be built leaves the verdict to the
		// whole snapshot, which is what the plain variant's rebuild returns.
		if restricted, ok := soloPayloadClosureSnapshot(p.snapshot, required); ok {
			return restricted, nil
		}
		return p.snapshot, nil
	}}, nil
}

// soloPayloadClosureSnapshot is the snapshot's policy over the required
// objects and every object their guards name as sources and endpoints, in
// turn and to any depth. It answers false when there is no required object or
// the closure of one cannot be built (an object is missing or erased, a
// source revision differs, the graph is cyclic, too deep or too large); the
// caller then resolves the whole snapshot.
//
// A caller that has run validateAuthority passes contributors that already
// include every endpoint and source, and the closure adds nothing to them: it
// is then only the test that the graph can be walked at all. The variant's
// rebuild, which has only the retained sources, gets the same objects from
// the closure.
//
// The permission of an object depends on that object, on the objects its
// guard names as sources and endpoints, in turn and to any depth, and on the
// policy. Resolving this snapshot therefore gives every required object the
// permission it has in the whole snapshot, without evaluating every other
// object of the store, and a decision of the closure's size.
//
// The decision holds no permission for an object outside the closure, which
// the caller does not read, and a re-admission no longer notices through this
// key that such an object changed. Its expiry is not narrowed by a promotion
// that only an object outside the closure would use, so the caller must have
// no promotion in the policy when it registers the key. A promotion that
// appears later changes the policy epoch, as does every change of a guard or
// a membership of any object; every decision carries the epoch, so a
// re-admission meets a changed decision.
//
// One more difference: resolving validates the objects of the snapshot it is
// given. An object with an invalid guard anywhere in the store refuses the
// whole snapshot; it does not refuse a closure it is not part of.
func soloPayloadClosureSnapshot(snapshot scopepolicy.Snapshot, required []string) (scopepolicy.Snapshot, bool) {
	if len(required) == 0 {
		return scopepolicy.Snapshot{}, false
	}
	restricted := snapshot
	restricted.Objects = make(map[string]scopepolicy.Object, len(required))
	for _, id := range required {
		if _, ok := restricted.Objects[id]; ok {
			continue
		}
		basis, err := snapshot.GraphObjectBasis(id)
		if err != nil {
			return scopepolicy.Snapshot{}, false
		}
		for _, o := range basis {
			// The snapshot's own object, not the basis' normalized copy.
			restricted.Objects[o.ID] = snapshot.Objects[o.ID]
		}
	}
	return restricted, true
}

// soloPayloadSeeds builds the payload's authority objects: identity, policy
// and dependency metadata of every retained source and contributor.
func (s *Store) soloPayloadSeeds(ctx context.Context, tx *sql.Tx, sources []soloRetainedSource, retainedErasureReceipt bool) (erasureSeeds, error) {
	var snapshot scopepolicy.Snapshot
	var err error
	if retainedErasureReceipt {
		snapshot, _, err = s.erasureAuthoritySnapshot(ctx, tx)
	} else {
		snapshot, _, err = s.authorizationSnapshot(ctx, tx)
	}
	if err != nil {
		return erasureSeeds{}, err
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	if len(sources) > 256 {
		return erasureSeeds{}, erasureBound()
	}
	for _, source := range sources {
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || source.Target.Validate() != nil || (source.Role != "privacy" && source.Role != "support") {
			return erasureSeeds{}, erasureNotFound()
		}
		if err = p.soloSourceAuthority(ctx, tx, source); err != nil {
			return erasureSeeds{}, err
		}
		switch source.Target.Kind {
		case "procedure", "working_context":
			// These identities bind whole histories, including contributors that
			// have disappeared from the latest projection.
			var head int64
			query := `SELECT head_revision FROM procedure_records WHERE candidate_id=?`
			if source.Target.Kind == "working_context" {
				query = `SELECT head_revision FROM working_context_records WHERE context_id=?`
			}
			if err = tx.QueryRowContext(ctx, query, source.Target.ID).Scan(&head); err != nil {
				return erasureSeeds{}, err
			}
			if source.Target.Kind == "procedure" {
				_, err = p.procedureObject(ctx, tx, source.Target.ID, head)
				if err == nil {
					err = soloProcedureEpisodeContributors(ctx, tx, &p, source.Target.ID)
				}
			} else {
				_, err = p.workingContextObject(ctx, tx, source.Target.ID, head)
				if err == nil {
					err = soloWorkingContextContributors(ctx, tx, &p, source.Target.ID)
				}
			}
			if err != nil {
				return erasureSeeds{}, err
			}
		}
	}
	return p, nil
}

func soloProcedureEpisodeContributors(ctx context.Context, tx *sql.Tx, p *erasureSeeds, id string) error {
	var episodes []string
	if err := erasureRows(ctx, tx, `SELECT DISTINCT dependency_id FROM procedure_dependencies WHERE candidate_id=? AND dependency_kind='episode' ORDER BY dependency_id`, domain.ErasureMaxObjects, func(rows *sql.Rows) error {
		var episode string
		if err := rows.Scan(&episode); err != nil {
			return err
		}
		episodes = append(episodes, episode)
		return nil
	}, id); err != nil {
		return err
	}
	for _, episode := range episodes {
		// Procedure membership metadata alone cannot release an episode's
		// historical evidence. This proves its complete normalized history and
		// assertion/evidence closure without reading header or entry content.
		if _, err := p.structuredEpisode(ctx, tx, episode); err != nil {
			return err
		}
	}
	return nil
}

func soloWorkingContextContributors(ctx context.Context, tx *sql.Tx, p *erasureSeeds, id string) error {
	var deps []erasureObjectKey
	if err := erasureRows(ctx, tx, `SELECT DISTINCT dependency_kind,dependency_id,dependency_revision FROM working_context_dependencies WHERE context_id=? ORDER BY dependency_kind,dependency_id,dependency_revision`, domain.ErasureMaxObjects, func(rows *sql.Rows) error {
		var d erasureObjectKey
		if err := rows.Scan(&d.Kind, &d.ID, &d.Revision); err != nil {
			return err
		}
		if domain.ValidateID(d.ID) != nil || d.Revision < 1 {
			return erasureNotFound()
		}
		deps = append(deps, d)
		return nil
	}, id); err != nil {
		return err
	}
	for _, d := range deps {
		if d.Kind == "state_effect" {
			identity, err := stateIntakeIdentity(ctx, tx, d.ID)
			if err != nil || identity.Sequence != d.Revision {
				return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
			}
			if _, err = p.operationalState(ctx, tx, d.ID); err != nil {
				return err
			}
		} else if err := p.operationalAuthority(ctx, tx, d.Kind, d.ID, d.Revision); err != nil {
			return err
		}
	}
	return nil
}
