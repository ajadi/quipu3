package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var workingContextFaultSeam func(string) error

func workingContextFault(phase string) error {
	if workingContextFaultSeam != nil {
		return workingContextFaultSeam(phase)
	}
	return nil
}

// A committed command returns its original receipt, not a newly assembled
// packet. Revalidate access and permanent deletion against its retained basis
// without treating a later, non-erasing revision as a failed command.
func (s *Store) workingContextReplayAuthority(a *selectionEventAccess, tx *leaseTransaction, principal string, prepared workingContextPrepared, id string, revision int64) error {
	rows, err := tx.tx.QueryContext(a.ctx, `SELECT dependency_kind,dependency_id,dependency_revision FROM working_context_dependencies WHERE context_id=? AND revision=? ORDER BY dependency_kind,dependency_id,dependency_revision LIMIT 513`, id, revision)
	if err != nil {
		return err
	}
	var deps []erasureObjectKey
	for rows.Next() {
		var dep erasureObjectKey
		if err = rows.Scan(&dep.Kind, &dep.ID, &dep.Revision); err != nil {
			break
		}
		deps = append(deps, dep)
	}
	if err == nil {
		err = rows.Err()
	}
	if err = errors.Join(err, rows.Close()); err != nil {
		return err
	}
	if len(deps) > 512 {
		return erasureBound()
	}
	selector := prepared.recipe.entry().AuthoritySelector()
	var atoms []string
	for _, dep := range deps {
		if domain.ValidateID(dep.ID) != nil || dep.Revision < 1 {
			return knowledgeNotFound()
		}
		if err = erasureIdentityAvailable(a.ctx, tx.tx, dep.Kind, dep.ID); err != nil {
			return err
		}
		var issued knowledgeAccess
		switch dep.Kind {
		case "knowledge":
			if dep.Revision > domain.MaxKnowledgeRevisions {
				return knowledgeNotFound()
			}
			metadata, e := loadKnowledgeMetadata(a.ctx, tx.tx, dep.ID, int(dep.Revision))
			if e != nil {
				return e
			}
			issued, err = s.knowledgeAuthority(a.ctx, tx.tx, principal, &selector, metadata, "get", false)
		case "assertion", "evidence", "state_effect":
			ref := domain.KnowledgeSource{AssertionID: dep.ID, Version: int(dep.Revision), Role: "unknown"}
			if dep.Kind != "assertion" {
				if dep.Kind == "state_effect" {
					identity, e := stateIntakeIdentity(a.ctx, tx.tx, dep.ID)
					if e != nil || identity.Sequence != dep.Revision {
						return knowledgeNotFound()
					}
				} else if dep.Revision != 1 {
					return knowledgeNotFound()
				}
				err = tx.tx.QueryRowContext(a.ctx, `SELECT assertion_id,version FROM assertion_versions WHERE evidence_id=?`, dep.ID).Scan(&ref.AssertionID, &ref.Version)
				if err != nil {
					return err
				}
			}
			var source knowledgeSource
			source, issued, err = s.invalidationSourceAccess(a.ctx, tx.tx, principal, &selector, ref)
			if err == nil {
				if err = erasureIdentityAvailable(a.ctx, tx.tx, "assertion", ref.AssertionID); err != nil {
					return err
				}
				if err = erasureIdentityAvailable(a.ctx, tx.tx, "evidence", source.evidence); err != nil {
					return err
				}
				if source.current != ref.Version {
					live, e := knowledgeLoadSource(a.ctx, tx.tx, domain.KnowledgeSource{AssertionID: ref.AssertionID, Version: source.current, Role: "unknown"})
					if e != nil {
						return e
					}
					if err = erasureIdentityAvailable(a.ctx, tx.tx, "evidence", live.evidence); err != nil {
						return err
					}
				}
			}
		case "atom":
			atoms = append(atoms, dep.ID)
			continue
		default:
			return knowledgeNotFound()
		}
		if err != nil {
			return err
		}
		if err = a.merge(tx.tx, issued); err != nil {
			return err
		}
	}
	if len(atoms) == 0 {
		return invalidationAccessCurrent(a.ctx, tx.tx, a.access)
	}
	snapshot, _, err := s.authorizationSnapshot(a.ctx, tx.tx)
	if err != nil {
		return err
	}
	for _, operation := range []string{"get", "graph_expand"} {
		decision, e := resolvePacketAuthority(a.ctx, snapshot, principal, &selector, operation, time.Now().UTC())
		if e != nil {
			return e
		}
		for _, id := range atoms {
			object, found := snapshot.Objects[id]
			if !found || !episodePermitted(snapshot, decision, object) {
				return knowledgeNotFound()
			}
		}
		issued := knowledgeAccess{decisions: []*authorizedAccess{{store: s, decision: decision}}, expires: decision.ExpiresAt}
		if err = a.merge(tx.tx, issued); err != nil {
			return err
		}
	}
	return nil
}

type workingContextIntent struct {
	Principal        string               `json:"principal"`
	CommandID        string               `json:"command_id"`
	ContextID        string               `json:"context_id"`
	ExpectedRevision int64                `json:"expected_revision"`
	Recipe           workingContextRecipe `json:"recipe"`
}

type workingContextStoredCommand struct {
	Intent  workingContextIntent            `json:"intent"`
	Receipt retrieval.WorkingContextReceipt `json:"receipt"`
}

// SaveWorkingContext owns the reserved transaction from trusted dependency
// discovery through admission, head CAS and whole-history erasure capacity.
func (s *Store) SaveWorkingContext(parent context.Context, principal string, command retrieval.WorkingContextCommand, admit scopepolicy.Admission) (_ retrieval.WorkingContextReceipt, retErr error) {
	var zero retrieval.WorkingContextReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete working context admission is required")
	}
	command, err := retrieval.NormalizeWorkingContextCommand(command)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	// Reserve finite observation capacity before the real driver BEGIN. The
	// inactive path ignores this private claim; it never activates a database.
	claim := &erasureBasisDriverClaim{maxRows: 65536, maxKeyBytes: 64 << 20}
	ctx = context.WithValue(ctx, erasureBasisDriverClaimKey{}, claim)
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	s.authority.Lock()
	defer s.authority.Unlock()
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { retErr = leaseCleanupError(retErr, tx.close()) }()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	prepared, err := s.authorizeWorkingContext(&a, tx, principal, command)
	if err != nil {
		return zero, err
	}
	work := a.ctx
	if err = invalidationAccessCurrent(work, tx.tx, a.access); err != nil {
		return zero, err
	}
	if err = erasureRestoreAvailable(work, tx.tx); err != nil {
		return zero, err
	}
	if err = erasureIdentityAvailable(work, tx.tx, "working_context", command.ContextID); err != nil {
		return zero, err
	}
	intent := workingContextIntent{principal, command.CommandID, command.ContextID, command.ExpectedRevision, prepared.recipe}
	intentRaw, err := json.Marshal(intent)
	if err != nil {
		return zero, err
	}
	fingerprint := knowledgeHash(intentRaw)

	// Metadata is read first; payload hydration requires an exact authorized
	// membership set. UUID possession cannot reveal another scope's recipe.
	var members, history string
	var head int64
	err = tx.tx.QueryRowContext(work, `SELECT memberships,head_revision,history_sha256 FROM working_context_records WHERE context_id=?`, command.ContextID).Scan(&members, &head, &history)
	fresh := errors.Is(err, sql.ErrNoRows)
	if err != nil && !fresh {
		return zero, err
	}
	membersRaw, err := json.Marshal(prepared.members)
	if err != nil {
		return zero, err
	}
	if !fresh && members != string(membersRaw) {
		return zero, knowledgeNotFound()
	}
	if !fresh && (head < 1 || head > 1024 || !validSHA256(history)) {
		return zero, knowledgeNotFound()
	}

	var replayContext, replayFingerprint string
	var replayRevision int64
	err = tx.tx.QueryRowContext(work, `SELECT context_id,revision,command_fingerprint FROM working_context_commands WHERE principal=? AND command_id=?`, principal, command.CommandID).Scan(&replayContext, &replayRevision, &replayFingerprint)
	if err == nil {
		if fresh || replayContext != command.ContextID || replayFingerprint != fingerprint || replayRevision < 1 || replayRevision > head {
			return zero, domain.Fail("conflict", "working context command has different intent")
		}
		if err = s.workingContextReplayAuthority(&a, tx, principal, prepared, command.ContextID, replayRevision); err != nil {
			return zero, err
		}
		expiry = a.access.expires
		work, err = tx.arm(expiry)
		if err != nil {
			return zero, err
		}
		var raw string
		if err = tx.tx.QueryRowContext(work, `SELECT payload FROM working_context_commands WHERE principal=? AND command_id=?`, principal, command.CommandID).Scan(&raw); err != nil {
			return zero, err
		}
		var stored workingContextStoredCommand
		if len(raw) > 32<<10 || selectionEventDecode(raw, &stored) != nil {
			return zero, knowledgeNotFound()
		}
		storedIntent, e := json.Marshal(stored.Intent)
		if e != nil || string(storedIntent) != string(intentRaw) || stored.Receipt.ContextID != command.ContextID || stored.Receipt.Revision != replayRevision || stored.Receipt.Validate(prepared.recipe.Profile.TaskID) != nil || stored.Receipt.RecordedAt.IsZero() {
			return zero, knowledgeNotFound()
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
		if err = tx.close(); err != nil {
			return zero, err
		}
		if err = a.access.current(tx.parent, s.db, tx); err != nil {
			return zero, err
		}
		return stored.Receipt, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if head != command.ExpectedRevision || (fresh && command.ExpectedRevision != 0) {
		return zero, domain.Fail("refresh_required", "working context revision changed")
	}
	if !fresh {
		var raw string
		if err = tx.tx.QueryRowContext(work, `SELECT payload FROM working_context_versions WHERE context_id=? AND revision=?`, command.ContextID, head).Scan(&raw); err != nil {
			return zero, err
		}
		prior, e := workingContextDecodeRecipe(raw)
		if e != nil {
			return zero, e
		}
		if prior.Entry.Project != prepared.recipe.Entry.Project || prior.Profile.TaskID != prepared.recipe.Profile.TaskID || !slices.Equal(prior.Entry.RelatedScopes, prepared.recipe.Entry.RelatedScopes) {
			return zero, domain.Fail("conflict", "working context task and scope identity are immutable")
		}
	}
	if err = s.workingContextUnique(work, tx.tx, command.ContextID, string(membersRaw), prepared.recipe); err != nil {
		return zero, err
	}
	prepared, err = s.assembleWorkingContext(&a, tx, principal, prepared)
	if err != nil {
		return zero, err
	}
	expiry = a.access.expires
	work, err = tx.arm(expiry)
	if err != nil {
		return zero, err
	}
	for _, item := range prepared.assembly.packet.Items {
		if item.Availability != "current" {
			return zero, domain.Fail("refresh_required", "working context source requires refresh")
		}
	}
	dependencies, err := workingContextDependencies(work, tx.tx, prepared)
	if err != nil {
		return zero, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding, err := retrieval.BindWorkingContextRevision(prepared.recipe.entry(), prepared.recipe.Profile, head+1, prepared.snapshot.Epoch, prepared.assembly.packet.Checkpoint, prepared.dependencies)
	if err != nil {
		return zero, err
	}
	receipt := retrieval.WorkingContextReceipt{ContextID: command.ContextID, WorkingContextRevision: binding, RecordedAt: now}
	storedRaw, err := json.Marshal(workingContextStoredCommand{intent, receipt})
	if err != nil || len(storedRaw) > 32<<10 {
		return zero, knowledgeSaturated()
	}
	payloadHash := knowledgeHash(prepared.raw)
	if fresh {
		history = strings.Repeat("0", 64)
	}
	historyRaw, err := json.Marshal(struct {
		Previous     string             `json:"previous"`
		ContextID    string             `json:"context_id"`
		Revision     int64              `json:"revision"`
		PayloadHash  string             `json:"payload_sha256"`
		CommandHash  string             `json:"command_sha256"`
		Dependencies []erasureObjectKey `json:"dependencies"`
	}{history, command.ContextID, head + 1, payloadHash, knowledgeHash(storedRaw), dependencies})
	if err != nil {
		return zero, err
	}
	historyHash := knowledgeHash(historyRaw)
	var scopeProjection cpScopePlan
	var projectionAdmission *cpScopeAdmissionDescriptor
	if fresh {
		scopeProjection, err = newCPScopePlan(erasureBasisCPWorkingContext, command.ContextID, string(membersRaw))
		if err != nil {
			return zero, tx.contextError(err)
		}
		descriptor := scopeProjection.admissionDescriptor()
		projectionAdmission = &descriptor
	}
	candidate := struct {
		Capability      string                      `json:"capability"`
		Command         json.RawMessage             `json:"command"`
		Memberships     []string                    `json:"memberships"`
		Dependencies    []erasureObjectKey          `json:"dependencies"`
		PayloadHash     string                      `json:"payload_sha256"`
		HistoryHash     string                      `json:"history_sha256"`
		ScopeProjection *cpScopeAdmissionDescriptor `json:"scope_projection,omitempty"`
	}{retrieval.WorkingContextVersion, storedRaw, prepared.members, dependencies, payloadHash, historyHash, projectionAdmission}
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return zero, tx.contextError(err)
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	// Bind the actual writer admission only after it accepted the complete
	// original candidate, and before any durable native or projection mutation.
	// Keep the original candidate alongside each later catalog cost; policy can
	// reject publication independently without losing the command identity.
	originalCandidate, err := json.Marshal(candidate)
	if err != nil {
		return zero, err
	}
	if err = tx.conn.Raw(func(raw any) error {
		adapter, ok := raw.(*leaseSQLiteConn)
		if !ok {
			return errErasureBasisDriverEnrollment
		}
		if adapter.basisOwner == nil {
			return nil // Existing inactive transaction: no native enrollment exists.
		}
		if adapter.basisOwner.claim != claim {
			return errErasureBasisDriverEnrollment
		}
		return adapter.bindOriginalBasisAdmission(erasureBasisDriverAdmission{
			admitCatalog: func(c context.Context, _ erasureBasisExecutor, cost erasureBasisPublicationCost) error {
				if err := tx.check(); err != nil {
					return err
				}
				// Publication runs inside driver Commit. Do not reenter
				// database/sql through tx.tx from this callback.
				if err := c.Err(); err != nil {
					return err
				}
				return admitAuthorization(c, admit, struct {
					Original json.RawMessage             `json:"working_context_original_candidate"`
					Cost     erasureBasisPublicationCost `json:"erasure_basis_publication_cost"`
				}{originalCandidate, cost})
			},
			policyAdmission:    admit,
			maxProjectionRows:  65536,
			maxProjectionBytes: 64 << 20,
		})
	}); err != nil {
		return zero, tx.contextError(err)
	}
	if fresh {
		if _, err = tx.tx.ExecContext(work, `INSERT INTO working_context_records VALUES(?,?,0,?,?)`, command.ContextID, string(membersRaw), history, now.UnixMicro()); err != nil {
			return zero, err
		}
		if err = scopeProjection.insert(work, tx.tx); err != nil {
			return zero, err
		}
	}
	if _, err = tx.tx.ExecContext(work, `INSERT INTO working_context_versions VALUES(?,?,?,?,?)`, command.ContextID, head+1, string(prepared.raw), payloadHash, now.UnixMicro()); err != nil {
		return zero, err
	}
	if _, err = tx.tx.ExecContext(work, `INSERT INTO working_context_commands VALUES(?,?,?,?,?,?,?)`, principal, command.CommandID, command.ContextID, head+1, fingerprint, string(storedRaw), now.UnixMicro()); err != nil {
		return zero, err
	}
	for _, dependency := range dependencies {
		if _, err = tx.tx.ExecContext(work, `INSERT INTO working_context_dependencies VALUES(?,?,?,?,?)`, command.ContextID, head+1, dependency.Kind, dependency.ID, dependency.Revision); err != nil {
			return zero, err
		}
	}
	result, err := tx.tx.ExecContext(work, `UPDATE working_context_records SET head_revision=?,history_sha256=? WHERE context_id=? AND head_revision=?`, head+1, historyHash, command.ContextID, head)
	if err != nil {
		return zero, err
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return zero, domain.Fail("refresh_required", "working context revision changed")
	}
	if err = s.workingContextCapacity(work, tx.tx, command.ContextID, head+1); err != nil {
		return zero, err
	}
	if err = workingContextFault("before_commit"); err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = tx.commit(); err != nil {
		return zero, err
	}
	if err = workingContextFault("after_commit"); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return receipt, nil
}

// Scan only bounded metadata first and hydrate authorized membership matches.
// A related-scope set is part of the immutable task identity.
func (s *Store) workingContextUnique(ctx context.Context, tx *sql.Tx, id, members string, recipe workingContextRecipe) error {
	rows, err := tx.QueryContext(ctx, `SELECT context_id,head_revision,memberships FROM working_context_records ORDER BY context_id LIMIT 129`)
	if err != nil {
		return err
	}
	type headRef struct {
		id       string
		revision int64
	}
	refs := []headRef{}
	count := 0
	for rows.Next() {
		var other, membership string
		var revision int64
		if err = rows.Scan(&other, &revision, &membership); err != nil {
			break
		}
		count++
		if other != id && membership == members {
			refs = append(refs, headRef{other, revision})
		}
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	if count > 128 {
		return knowledgeSaturated()
	}
	for _, ref := range refs {
		if err = erasureIdentityAvailable(ctx, tx, "working_context", ref.id); err != nil {
			// Permanently erased task recipes no longer occupy a live task name.
			if code := workingContextErased(ctx, tx, ref.id); code {
				continue
			}
			return err
		}
		var raw string
		if err = tx.QueryRowContext(ctx, `SELECT payload FROM working_context_versions WHERE context_id=? AND revision=?`, ref.id, ref.revision).Scan(&raw); err != nil {
			return err
		}
		other, e := workingContextDecodeRecipe(raw)
		if e != nil {
			return e
		}
		if other.Entry.Project == recipe.Entry.Project && other.Profile.TaskID == recipe.Profile.TaskID && slices.Equal(other.Entry.RelatedScopes, recipe.Entry.RelatedScopes) {
			return domain.Fail("conflict", "working context task identity already exists")
		}
	}
	return supersessionContextCurrent(ctx)
}

func workingContextErased(ctx context.Context, tx *sql.Tx, id string) bool {
	var erased bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='working_context' AND object_id=?) OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=?)`, id, id).Scan(&erased)
	return err == nil && erased
}
