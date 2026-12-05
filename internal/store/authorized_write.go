package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (a *authorizedAccess) Create(ctx context.Context, c scopepolicy.Creation, admission scopepolicy.Admission) (scopepolicy.Receipt, error) {
	return a.createLeased(ctx, c, nil, admission)
}

// CreateEnrolled is Create inside the caller's Solo session (see
// solo_enrolled_write.go); a session that is not active takes no effect.
func (a *authorizedAccess) CreateEnrolled(ctx context.Context, c scopepolicy.Creation, enroll scopepolicy.SoloEnrollment, admission scopepolicy.Admission) (scopepolicy.Receipt, error) {
	return a.createLeased(ctx, c, &enroll, admission)
}

// createLeased is the transaction-owning creation. With enroll set and the
// session active, the creation commits as a session effect in the same
// transaction (createSoloUsing); otherwise it is the plain authorized creation.
func (a *authorizedAccess) createLeased(ctx context.Context, c scopepolicy.Creation, enroll *scopepolicy.SoloEnrollment, admission scopepolicy.Admission) (_ scopepolicy.Receipt, retErr error) {
	defer func() { a.store.recordAuthorizationDenial(retErr) }()
	claim := &erasureBasisDriverClaim{maxRows: 65536, maxKeyBytes: 64 << 20}
	ctx = context.WithValue(ctx, erasureBasisDriverClaimKey{}, claim)
	a.store.authority.Lock()
	defer a.store.authority.Unlock()
	g, err := a.store.beginLeaseTransaction(ctx)
	if err != nil {
		return scopepolicy.Receipt{}, err
	}
	defer func() { retErr = leaseCleanupError(retErr, g.close()) }()
	work, err := g.arm(a.decision.ExpiresAt)
	if err != nil {
		return scopepolicy.Receipt{}, err
	}
	if enroll != nil {
		binding, active, e := a.store.soloEnrollmentBinding(work, g.tx, a.decision.Principal, *enroll)
		if e != nil {
			return scopepolicy.Receipt{}, e
		}
		if active {
			receipt, e := a.createSoloUsing(work, g.tx, c, binding, admission)
			if e != nil {
				return scopepolicy.Receipt{}, e
			}
			if e = g.commit(); e != nil {
				return scopepolicy.Receipt{}, e
			}
			return receipt, nil
		}
	}
	receipt, err := a.createUsingBeforeMutation(work, g.tx, c, admission, nil, func(candidate any) error {
		original, err := json.Marshal(candidate)
		if err != nil {
			return err
		}
		return g.conn.Raw(func(raw any) error {
			adapter, ok := raw.(*leaseSQLiteConn)
			if !ok {
				return errErasureBasisDriverEnrollment
			}
			if adapter.basisOwner == nil {
				return nil // An inactive connection acquires no enrollment.
			}
			if adapter.basisOwner.claim != claim {
				return errErasureBasisDriverEnrollment
			}
			return adapter.bindOriginalBasisAdmission(erasureBasisDriverAdmission{
				admitCatalog: func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
					// Driver Commit owns the connection: never query g.tx here.
					if err := g.check(); err != nil {
						return err
					}
					if err := authorizationContextError(ctx); err != nil {
						return err
					}
					if err := admitAuthorization(ctx, admission, struct {
						Original json.RawMessage             `json:"create_original_candidate"`
						Cost     erasureBasisPublicationCost `json:"erasure_basis_publication_cost"`
					}{original, cost}); err != nil {
						return err
					}
					return g.check()
				},
				policyAdmission: admission, maxProjectionRows: 65536, maxProjectionBytes: 64 << 20,
			})
		})
	})
	if err != nil {
		return scopepolicy.Receipt{}, err
	}
	if err = g.commit(); err != nil {
		return scopepolicy.Receipt{}, err
	}
	return receipt, nil
}

// createUsing is the shared authorized creation transaction; memory policy adds
// retained Evidence restrictions after independently checking their authority.
func (a *authorizedAccess) createUsing(ctx context.Context, tx *sql.Tx, c scopepolicy.Creation, admission scopepolicy.Admission, restrictions []string, mutated ...func() error) (scopepolicy.Receipt, error) {
	return a.createUsingBeforeMutation(ctx, tx, c, admission, restrictions, nil, mutated...)
}

// Only the transaction-owning Create supplies beforeMutation. Shared callers
// keep their own transaction and publication authority; no detached transaction
// is enrolled by this shared creation implementation.
func (a *authorizedAccess) createUsingBeforeMutation(ctx context.Context, tx *sql.Tx, c scopepolicy.Creation, admission scopepolicy.Admission, restrictions []string, beforeMutation func(any) error, mutated ...func() error) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	if c.RelationType == "contradicts" {
		return zero, domain.Invalid("use an explicit contradiction command")
	}
	if c.RelationType == "supersedes" {
		return zero, domain.Invalid("use an explicit supersession command")
	}
	if err := a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if err := a.decision.InitialMemberships(c.Memberships); err != nil {
		return zero, err
	}
	if domain.ValidateID(c.Atom.ID) != nil || domain.ValidateID(c.EventID) != nil || !scopepolicy.Text(c.Reason) || c.Atom.Revision != 1 || c.Atom.Status != "active" || c.Atom.CreatedAt.IsZero() || !c.Atom.CreatedAt.Equal(c.Atom.UpdatedAt) {
		return zero, domain.Invalid("invalid admitted creation")
	}
	if _, exists := a.snapshot.Objects[c.Atom.ID]; exists {
		return zero, domain.Fail("conflict", "object already exists")
	}
	if len(c.Endpoints) != 0 && len(c.Endpoints) != 2 || len(c.Endpoints) > 0 && a.decision.Operation != "relation_write" || len(c.Endpoints) == 0 && a.decision.Operation != "write" {
		return zero, domain.Invalid("relation writes require two endpoints and relation authority")
	}
	if len(c.Sources) > 255 || len(c.Dependencies) > 255 || len(c.Sources) > 0 && len(c.Dependencies) > 0 {
		return zero, domain.Invalid("use one bounded dependency input form")
	}
	if c.RelationType != "" && (!scopepolicy.ValidRelationType(c.RelationType) || len(c.Endpoints) != 2) {
		return zero, domain.Invalid("a supported relation type requires two endpoints")
	}
	if len(c.Endpoints) == 2 && c.RelationType == "" {
		c.RelationType = "related_to"
	}
	guard := scopepolicy.Guard{EvidenceState: "available", Endpoints: slices.Clone(c.Endpoints), RelationType: c.RelationType}
	for _, id := range c.Endpoints {
		if _, ok := a.decision.Permissions[id]; !ok {
			return zero, domain.Fail("policy_rejected", "both relation endpoints must be authorized")
		}
	}
	dependencies := slices.Clone(c.Dependencies)
	for _, id := range c.Sources {
		dependencies = append(dependencies, scopepolicy.Source{ID: id, Revision: a.snapshot.Objects[id].Revision})
	}
	for _, source := range dependencies {
		if _, ok := a.decision.Permissions[source.ID]; !ok {
			return zero, domain.Fail("policy_rejected", "source must be an authorized target object")
		}
	}
	resolved, err := a.snapshot.ResolveDependencies(dependencies, c.Endpoints)
	if err != nil {
		return zero, err
	}
	guard.Sources, guard.Restrictions = resolved.Sources, resolved.Restrictions
	guard.Restrictions = append(guard.Restrictions, restrictions...)
	slices.Sort(guard.Restrictions)
	guard.Restrictions = slices.Compact(guard.Restrictions)
	if err := guard.Validate(a.snapshot.Scopes); err != nil {
		return zero, err
	}
	// Check the resulting object itself, including absolute object denies. Initial
	// membership approval alone cannot authorize a guarded derived object.
	// Creation may retain a restricted derivation without authorizing its release;
	// all source objects and destination writes were checked independently above.
	if a.snapshot.AbsoluteDenied(a.decision, c.Atom.ID) {
		return zero, domain.Fail("policy_rejected", "object creation is denied")
	}
	atom := c.Atom
	if atom.Value.Version == 0 {
		atom.Value = domain.LegacyUnknownValueProfile()
	}
	if err := atom.Value.Validate(); err != nil {
		return zero, err
	}
	// Physical storage is not a visibility label. It remains a valid compatibility
	// key, but the marker suppresses all legacy membership and content paths.
	atom.Scope = domain.Scope{Mode: "global"}
	payload, err := json.Marshal(atom)
	if err != nil {
		return zero, err
	}
	provenance, err := json.Marshal(atom.Provenance)
	if err != nil {
		return zero, err
	}
	rawGuard, err := json.Marshal(guard)
	if err != nil {
		return zero, err
	}
	memberships := make([]membershipCandidate, 0, len(c.Memberships))
	for _, scope := range c.Memberships {
		memberships = append(memberships, membershipCandidate{atom.ID, scope, true, 1, a.decision.Principal, c.Reason, scopepolicy.Version, atom.CreatedAt.UnixMicro(), "insert"})
	}
	// The event payload is exactly Atom; tags and FTS content also derive from it.
	// GuardRevision and AuthorizationModel cover the other inserted metadata.
	projectionCost := guardProjectionCreateCost(atom.ID, guard)
	if len(rawGuard) > 65536 || projectionCost.Facts+projectionCost.Relations > 65796 || 8192+projectionCost.MetadataBytes+projectionCost.ReferenceBytes > 16<<20 {
		return zero, errErasureBasisMutationBudget
	}
	candidate := struct {
		Atom               domain.Atom                 `json:"atom"`
		EventID            string                      `json:"event_id"`
		CommandID          string                      `json:"command_id"`
		EventKind          string                      `json:"event_kind"`
		PayloadVersion     int                         `json:"payload_version"`
		Guard              scopepolicy.Guard           `json:"guard"`
		GuardRevision      int64                       `json:"guard_revision"`
		Memberships        []membershipCandidate       `json:"memberships"`
		AuthorizationModel string                      `json:"authorization_model"`
		GuardProjection    erasureBasisPublicationCost `json:"guard_projection_cost"`
	}{atom, c.EventID, c.EventID, "created", 1, guard, 1, memberships, scopepolicy.Version, projectionCost}
	if err = admitAuthorization(ctx, admission, candidate); err != nil {
		return zero, err
	}
	// Neither admission nor waiting for the transaction may extend the lease.
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if beforeMutation != nil {
		if err = beforeMutation(candidate); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO scopes(scope_key,mode,project_id) VALUES(?,?,?) ON CONFLICT(scope_key) DO NOTHING", atom.Scope.Key(), atom.Scope.Mode, atom.Scope.ProjectID); err != nil {
		return zero, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO atoms(id,scope_key,session_id,memory_class,kind,content,created_at,updated_at,valid_from,valid_until,confidence,importance,provenance,status,revision,authorization_model) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'scope-policy-v1')`, atom.ID, atom.Scope.Key(), atom.SessionID, atom.MemoryClass, atom.Kind, atom.Content, atom.CreatedAt.UnixMicro(), atom.UpdatedAt.UnixMicro(), micros(atom.ValidFrom), micros(atom.ValidUntil), atom.Confidence, atom.Importance, string(provenance), atom.Status, atom.Revision)
	if err != nil {
		return zero, err
	}
	if err = insertValueProfile(ctx, tx, atom); err != nil {
		return zero, err
	}
	for _, tag := range atom.Tags {
		if _, err = tx.ExecContext(ctx, "INSERT INTO atom_tags(atom_id,tag) VALUES(?,?)", atom.ID, tag); err != nil {
			return zero, err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO object_guards(atom_id,revision,guard) VALUES(?,1,?)", atom.ID, string(rawGuard)); err != nil {
		return zero, err
	}
	for _, scope := range c.Memberships {
		if _, err = tx.ExecContext(ctx, `INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at) VALUES(?,?,1,1,?,?,?,?)`, atom.ID, scope, a.decision.Principal, c.Reason, scopepolicy.Version, atom.CreatedAt.UnixMicro()); err != nil {
			return zero, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,'created',?,1,?)`, c.EventID, c.EventID, atom.Scope.Key(), atom.ID, atom.Revision, atom.CreatedAt.UnixMicro(), string(payload))
	if err != nil {
		return zero, err
	}
	// Guarded callers advance only their exact canonical mutation phase before
	// the additional historical metadata admission checks current authority.
	for _, hook := range mutated {
		if hook != nil {
			if err = hook(); err != nil {
				return zero, err
			}
		}
	}
	if err = syncAuthorizedGuardProjection(ctx, tx, atom.ID, admission); err != nil {
		return zero, err
	}
	if err = a.store.captureSoloEventAuthority(ctx, tx, c.EventID, func(candidate any) error {
		return admitAuthorization(ctx, admission, candidate)
	}); err != nil {
		return zero, err
	}
	post := a.clone()
	post.decision.Epoch += 1 + int64(len(c.Memberships))
	if err = post.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	return scopepolicy.Receipt{ObjectID: atom.ID, Revision: 1}, nil
}

func (a *authorizedAccess) ChangeMembership(ctx context.Context, c scopepolicy.MembershipChange, admission scopepolicy.Admission) (_ scopepolicy.Receipt, retErr error) {
	defer func() { a.store.recordAuthorizationDenial(retErr) }()
	var zero scopepolicy.Receipt
	claim := &erasureBasisDriverClaim{maxRows: 65536, maxKeyBytes: 64 << 20}
	ctx = context.WithValue(ctx, erasureBasisDriverClaimKey{}, claim)
	a.store.authority.Lock()
	defer a.store.authority.Unlock()
	if err := a.current(ctx); err != nil {
		return zero, err
	}
	if a.decision.Operation != "membership_admin" || !scopepolicy.Text(c.Reason) || c.ExpectedRevision < 0 {
		return zero, domain.Invalid("membership administration requires evidence and revision")
	}
	if _, ok := a.decision.Permissions[c.ObjectID]; !ok {
		return zero, domain.Fail("not_found", "object not found")
	}
	if _, ok := a.decision.Grants[c.Scope]; !ok {
		return zero, domain.Fail("policy_rejected", "destination membership authority is required")
	}
	g, err := a.store.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { retErr = leaseCleanupError(retErr, g.close()) }()
	ctx, err = g.arm(a.decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	tx := g.tx
	var revision int64
	err = tx.QueryRowContext(ctx, "SELECT coalesce((SELECT revision FROM atom_memberships WHERE atom_id=? AND scope_id=?),0)", c.ObjectID, c.Scope).Scan(&revision)
	if err != nil {
		return zero, err
	}
	if revision != c.ExpectedRevision {
		return zero, domain.Fail("conflict", "membership revision changed")
	}
	now := time.Now().UTC().UnixMicro()
	action := "update"
	if revision == 0 {
		action = "insert"
		if !c.Active {
			return zero, domain.Invalid("cannot revoke an absent membership")
		}
	}
	candidate := membershipCandidate{c.ObjectID, c.Scope, c.Active, revision + 1, a.decision.Principal, c.Reason, scopepolicy.Version, now, action}
	if err = admitAuthorization(ctx, admission, candidate); err != nil {
		return zero, err
	}
	if err = a.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	original, err := json.Marshal(candidate)
	if err != nil {
		return zero, err
	}
	if err = g.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return errErasureBasisDriverEnrollment
		}
		if adapter.basisOwner == nil {
			return nil
		}
		if adapter.basisOwner.claim != claim {
			return errErasureBasisDriverEnrollment
		}
		return adapter.bindOriginalBasisAdmission(erasureBasisDriverAdmission{
			admitCatalog: func(ctx context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
				// Commit owns the driver connection; this callback performs no SQL.
				if err := g.check(); err != nil {
					return err
				}
				if err := authorizationContextError(ctx); err != nil {
					return err
				}
				if err := admitAuthorization(ctx, admission, struct {
					Original json.RawMessage             `json:"membership_original_candidate"`
					Cost     erasureBasisPublicationCost `json:"erasure_basis_publication_cost"`
				}{original, cost}); err != nil {
					return err
				}
				return g.check()
			},
			policyAdmission: admission, maxProjectionRows: 65536, maxProjectionBytes: 64 << 20,
		})
	}); err != nil {
		return zero, err
	}
	if revision == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO atom_memberships(atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at) VALUES(?,?,1,1,?,?,?,?)`, c.ObjectID, c.Scope, a.decision.Principal, c.Reason, scopepolicy.Version, now)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE atom_memberships SET active=?,revision=revision+1,actor=?,reason=?,policy_version=?,changed_at=? WHERE atom_id=? AND scope_id=? AND revision=?`, c.Active, a.decision.Principal, c.Reason, scopepolicy.Version, now, c.ObjectID, c.Scope, revision)
	}
	if err != nil {
		return zero, err
	}
	post := a.clone()
	post.decision.Epoch++
	if err = post.currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	if err = g.commit(); err != nil {
		return zero, err
	}
	return scopepolicy.Receipt{ObjectID: c.ObjectID, Revision: revision + 1}, nil
}
