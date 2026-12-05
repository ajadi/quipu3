package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	maintenanceOwnerJobs    = 1000
	maintenanceOwnerBytes   = 8 << 20
	maintenanceAllJobs      = 10000
	maintenanceAllBytes     = 64 << 20
	maintenanceHorizon      = 30 * 24 * time.Hour
	maintenanceCleanupBatch = 64
)

func maintenanceQuotaExceeded(ownerCount, ownerBytes, allCount, allBytes, charge int) bool {
	return ownerCount >= maintenanceOwnerJobs || ownerBytes+charge > maintenanceOwnerBytes ||
		allCount >= maintenanceAllJobs || allBytes+charge > maintenanceAllBytes
}

// A test seam at the durable boundary; a process crash here must leave either
// the old or the complete new state, never a half-acknowledged transition.
var maintenanceCommitSeam func(stage string)

type maintenanceRow struct {
	ID, Principal, Selector, Scopes, Handler, Key, Fingerprint, Sources, Token, Input, State string
	Version, Priority, Attempts                                                              int
	Created, Eligible                                                                        int64
	LeaseUntil                                                                               sql.NullInt64
	LeaseToken                                                                               sql.NullString
	Result                                                                                   sql.NullString
	TerminalCode                                                                             sql.NullString
	Finished                                                                                 sql.NullInt64
	Accounted                                                                                int
}

const maintenanceColumns = `job_id,principal,selector,scopes,handler,handler_version,idempotency_key,fingerprint,sources,dependency_token,input,priority,state,attempts,created_at,eligible_at,lease_until,lease_token,result,terminal_code,finished_at,accounted_bytes`

var maintenanceJoinedColumns = "j." + strings.ReplaceAll(maintenanceColumns, ",", ",j.")

func scanMaintenance(row interface{ Scan(...any) error }) (maintenanceRow, error) {
	var j maintenanceRow
	err := row.Scan(&j.ID, &j.Principal, &j.Selector, &j.Scopes, &j.Handler, &j.Version, &j.Key, &j.Fingerprint, &j.Sources, &j.Token, &j.Input, &j.Priority, &j.State, &j.Attempts, &j.Created, &j.Eligible, &j.LeaseUntil, &j.LeaseToken, &j.Result, &j.TerminalCode, &j.Finished, &j.Accounted)
	return j, err
}

func maintenanceUnavailable() error {
	return domain.Fail("not_found", "maintenance job is unavailable")
}

func maintenanceStaleAuthority(err error) bool {
	var failure *domain.Error
	return errors.As(err, &failure) && (failure.Code == "policy_rejected" || failure.Code == "not_found" || failure.Code == "invalid_argument")
}

// Resolve only the named object's dependency closure. Resolving the entire
// Core object registry for each queue candidate would make claim time grow
// with unrelated memory, even though the full snapshot is loaded only once.
func maintenanceView(full scopepolicy.Snapshot, root string) (scopepolicy.Snapshot, error) {
	view := full
	view.Objects = make(map[string]scopepolicy.Object)
	var visit func(string) error
	visit = func(id string) error {
		if _, exists := view.Objects[id]; exists {
			return nil
		}
		if len(view.Objects) >= 256 {
			return maintenanceUnavailable()
		}
		object, exists := full.Objects[id]
		if !exists {
			return maintenanceUnavailable()
		}
		view.Objects[id] = object
		for _, endpoint := range object.Guard.Endpoints {
			if err := visit(endpoint); err != nil {
				return err
			}
		}
		for _, source := range object.Guard.Sources {
			if err := visit(source.ID); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit(root); err != nil {
		return view, err
	}
	return view, nil
}

func canonicalMaintenance(r maintenance.Request) (maintenance.Request, []byte, error) {
	if r.Selector == nil || len(r.Scopes) == 0 || len(r.Scopes) > 256 || len(r.Sources) > 32 ||
		!scopepolicy.Text(r.Handler) || len(r.Handler) > 128 || r.HandlerVersion < 1 || r.HandlerVersion > 65535 ||
		!scopepolicy.Text(r.IdempotencyKey) || len(r.IdempotencyKey) > 128 || len(r.DependencyToken) > 1024 ||
		r.Priority < 0 || r.Priority > 3 || len(r.Input) < 2 || len(r.Input) > maintenance.MaxInputBytes || !json.Valid(r.Input) {
		return r, nil, domain.Invalid("invalid bounded maintenance request")
	}
	for _, scope := range r.Scopes {
		if !scopepolicy.ScopeID(scope) {
			return r, nil, domain.Invalid("invalid maintenance scope")
		}
	}
	r.Scopes = slices.Clone(r.Scopes)
	sort.Strings(r.Scopes)
	for i, scope := range r.Scopes {
		if i > 0 && scope == r.Scopes[i-1] {
			return r, nil, domain.Invalid("duplicate maintenance scope")
		}
	}
	r.Selector = &scopepolicy.Selector{CurrentProject: r.Selector.CurrentProject, RelatedScopes: slices.Clone(r.Selector.RelatedScopes), Consumer: r.Selector.Consumer, TaskID: r.Selector.TaskID, SessionID: r.Selector.SessionID}
	sort.Strings(r.Selector.RelatedScopes)
	r.Sources = slices.Clone(r.Sources)
	if r.Sources == nil {
		r.Sources = []maintenance.Source{}
	}
	sort.Slice(r.Sources, func(i, j int) bool {
		if r.Sources[i].Kind != r.Sources[j].Kind {
			return r.Sources[i].Kind < r.Sources[j].Kind
		}
		return r.Sources[i].ID < r.Sources[j].ID
	})
	for i, source := range r.Sources {
		if (source.Kind != "atom" && source.Kind != "evidence" && source.Kind != "assertion" && source.Kind != "temporal" && source.Kind != "knowledge") || domain.ValidateID(source.ID) != nil || source.Revision < 1 ||
			i > 0 && source.Kind == r.Sources[i-1].Kind && source.ID == r.Sources[i-1].ID {
			return r, nil, domain.Invalid("invalid maintenance source")
		}
	}
	var value any
	if err := json.Unmarshal(r.Input, &value); err != nil {
		return r, nil, domain.Invalid("invalid maintenance input")
	}
	input, err := json.Marshal(value)
	if err != nil || len(input) > maintenance.MaxInputBytes {
		return r, nil, domain.Invalid("maintenance input exceeds bound")
	}
	r.Input = input
	canonical, err := json.Marshal(r)
	if err != nil || len(canonical) > domain.MaxContentBytes {
		return r, nil, domain.Invalid("maintenance request exceeds policy bound")
	}
	return r, canonical, nil
}

func (j maintenanceRow) request() (maintenance.Request, error) {
	var selector scopepolicy.Selector
	var scopes []string
	var sources []maintenance.Source
	if json.Unmarshal([]byte(j.Selector), &selector) != nil || json.Unmarshal([]byte(j.Scopes), &scopes) != nil || json.Unmarshal([]byte(j.Sources), &sources) != nil {
		return maintenance.Request{}, domain.Fail("storage_error", "maintenance authority metadata is invalid")
	}
	return maintenance.Request{Selector: &selector, Scopes: scopes, Handler: j.Handler, HandlerVersion: j.Version, IdempotencyKey: j.Key, Sources: sources, DependencyToken: j.Token, Input: json.RawMessage(j.Input), Priority: j.Priority}, nil
}

// maintenanceAuthority resolves current policy and exact sources inside the
// caller's transaction. A source reference never supplies its own membership.
func (s *Store) maintenanceAuthority(ctx context.Context, tx *sql.Tx, principal string, r maintenance.Request, operation, sourceOperation string, at time.Time) (scopepolicy.Decision, error) {
	return s.maintenanceAuthorityWithSnapshot(ctx, tx, principal, r, operation, sourceOperation, at, nil)
}

func (s *Store) maintenanceAuthorityWithSnapshot(ctx context.Context, tx *sql.Tx, principal string, r maintenance.Request, operation, sourceOperation string, at time.Time, loaded *scopepolicy.Snapshot) (scopepolicy.Decision, error) {
	var snapshot scopepolicy.Snapshot
	var err error
	if loaded == nil {
		snapshot, _, err = s.authorizationSnapshot(ctx, tx)
		if err != nil {
			return scopepolicy.Decision{}, err
		}
	} else {
		snapshot = *loaded
	}
	base := snapshot
	base.Objects = map[string]scopepolicy.Object{}
	decision, err := base.Resolve(principal, r.Selector, operation, at)
	if err != nil {
		return scopepolicy.Decision{}, err
	}
	if len(decision.Grants) == 0 {
		return scopepolicy.Decision{}, domain.Fail("policy_rejected", "maintenance authority is unavailable")
	}
	for _, scope := range r.Scopes {
		if !decision.Selected[scope] {
			return scopepolicy.Decision{}, domain.Fail("policy_rejected", "maintenance scope is outside selector")
		}
		if _, ok := decision.Grants[scope]; !ok {
			return scopepolicy.Decision{}, domain.Fail("policy_rejected", "maintenance scope is not authorized")
		}
	}
	if operation == "write" {
		if err := decision.InitialMemberships(r.Scopes); err != nil {
			return scopepolicy.Decision{}, err
		}
	}
	if len(r.Sources) == 0 {
		return decision, nil
	}
	for _, source := range r.Sources {
		if err = erasureIdentityAvailable(ctx, tx, source.Kind, source.ID); err != nil {
			return scopepolicy.Decision{}, err
		}
		var object scopepolicy.Object
		var sourceSnapshot scopepolicy.Snapshot
		switch source.Kind {
		case "knowledge":
			expiry, err := s.knowledgeMaintenanceAuthority(ctx, tx, principal, r.Selector, source.ID, source.Revision, sourceOperation)
			if err != nil {
				return scopepolicy.Decision{}, err
			}
			if expiry.Before(decision.ExpiresAt) {
				decision.ExpiresAt = expiry
			}
			continue
		case "atom":
			object = snapshot.Objects[source.ID]
			if object.ID == "" || object.Revision != source.Revision {
				return scopepolicy.Decision{}, maintenanceUnavailable()
			}
			sourceSnapshot, err = maintenanceView(snapshot, source.ID)
			if err != nil {
				return scopepolicy.Decision{}, err
			}
		case "temporal":
			object, err = s.temporalMaintenanceObject(ctx, tx, principal, r.Selector, source.ID, source.Revision, sourceOperation)
			if err != nil {
				return scopepolicy.Decision{}, err
			}
			sourceSnapshot = scopepolicy.Snapshot{CoreID: snapshot.CoreID, Epoch: snapshot.Epoch, Scopes: snapshot.Scopes, Policy: snapshot.Policy, Objects: map[string]scopepolicy.Object{source.ID: object}}
		case "evidence", "assertion":
			var scopes string
			var revision int64
			if source.Kind == "evidence" {
				err = tx.QueryRowContext(ctx, `SELECT evidence_version,memberships FROM evidence_records WHERE evidence_id=?`, source.ID).Scan(&revision, &scopes)
			} else {
				var evidenceID, supporting, opposing string
				err = tx.QueryRowContext(ctx, `SELECT a.current_version,e.memberships,v.evidence_id,v.supporting_roots,v.opposing_roots FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE a.assertion_id=?`, source.ID).Scan(&revision, &scopes, &evidenceID, &supporting, &opposing)
				if err == nil {
					var roots []struct {
						EvidenceID string `json:"evidence_id"`
						Version    int64  `json:"version"`
					}
					var opposingRoots []json.RawMessage
					if json.Unmarshal([]byte(supporting), &roots) != nil || json.Unmarshal([]byte(opposing), &opposingRoots) != nil || len(roots) != 1 || roots[0].EvidenceID != evidenceID || roots[0].Version != 1 || len(opposingRoots) != 0 {
						return scopepolicy.Decision{}, maintenanceUnavailable()
					}
				}
			}
			if errors.Is(err, sql.ErrNoRows) || err == nil && revision != source.Revision {
				return scopepolicy.Decision{}, maintenanceUnavailable()
			}
			if err != nil {
				return scopepolicy.Decision{}, err
			}
			object, err = provenanceObject(source.ID, scopes)
			if err != nil {
				return scopepolicy.Decision{}, err
			}
			object.Revision = revision
			sourceSnapshot = scopepolicy.Snapshot{CoreID: snapshot.CoreID, Epoch: snapshot.Epoch, Scopes: snapshot.Scopes, Policy: snapshot.Policy, Objects: map[string]scopepolicy.Object{source.ID: object}}
		default:
			return scopepolicy.Decision{}, maintenanceUnavailable()
		}
		sourceDecision, err := sourceSnapshot.Resolve(principal, r.Selector, sourceOperation, at)
		if err != nil {
			return scopepolicy.Decision{}, err
		}
		permission, ok := sourceDecision.Permissions[source.ID]
		if !ok || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 || sourceSnapshot.AbsoluteDenied(sourceDecision, source.ID) {
			return scopepolicy.Decision{}, maintenanceUnavailable()
		}
		// A maintenance output derives from every named source. An ordinary read
		// may use one of several memberships, but derivation must retain their
		// conjunction, including the current transitive source restrictions.
		restrictions, restrictionErr := sourceSnapshot.ContributingRestrictions(source.ID)
		if restrictionErr != nil {
			return scopepolicy.Decision{}, maintenanceUnavailable()
		}
		for _, scope := range restrictions {
			if _, allowed := sourceDecision.Grants[scope]; !allowed {
				return scopepolicy.Decision{}, maintenanceUnavailable()
			}
		}
		for _, membership := range object.Memberships {
			witnessed := false
			for _, witness := range permission.Witnesses {
				if witness.Scope == membership.Scope {
					witnessed = true
					break
				}
			}
			if !witnessed {
				return scopepolicy.Decision{}, maintenanceUnavailable()
			}
		}
		if sourceDecision.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = sourceDecision.ExpiresAt
		}
	}
	return decision, nil
}

func maintenanceFingerprint(canonical []byte) string {
	hash := sha256.Sum256(canonical)
	return hex.EncodeToString(hash[:])
}

func maintenanceJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func maintenanceCharge(principal string, r maintenance.Request) int {
	return maintenance.MaxResultBytes + len(principal) + len(r.Handler) + len(r.IdempotencyKey) +
		len(r.DependencyToken) + len(r.Input) + len(maintenanceJSON(r.Selector)) +
		len(maintenanceJSON(r.Scopes)) + len(maintenanceJSON(r.Sources)) + 512
}

// A maximum input and maximum result cannot fit in one policy envelope.
// Admit the complete row metadata/input and its result under the same job ID
// before the transaction changes state.
func admitMaintenanceRow(ctx context.Context, admission scopepolicy.Admission, action string, row maintenanceRow) error {
	result := row.Result
	row.Result = sql.NullString{}
	if err := admitAuthorization(ctx, admission, struct {
		Action string         `json:"action"`
		Job    maintenanceRow `json:"job"`
	}{action, row}); err != nil {
		return err
	}
	if result.Valid {
		return admitAuthorization(ctx, admission, struct {
			Action string `json:"action"`
			JobID  string `json:"job_id"`
			Result string `json:"result"`
		}{action, row.ID, result.String})
	}
	return nil
}

// The cleanup is internal and bounded. Each complete row, including its
// content-bearing input/result, is admitted before the terminal key is removed.
func cleanupMaintenance(ctx context.Context, tx *sql.Tx, admission scopepolicy.Admission, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE state IN ('succeeded','cancelled','failed') AND finished_at<?`+erasureMaintenanceAvailableSQL+` ORDER BY finished_at,job_id LIMIT ?`, now.Add(-maintenanceHorizon).UnixMicro(), maintenanceCleanupBatch)
	if err != nil {
		return err
	}
	var expired []maintenanceRow
	for rows.Next() {
		j, scanErr := scanMaintenance(rows)
		if scanErr != nil {
			rows.Close()
			return scanErr
		}
		expired = append(expired, j)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, j := range expired {
		if err = admitMaintenanceRow(ctx, admission, "expire_maintenance_job", j); err != nil {
			return err
		}
		projection, prepareErr := erasureBasisPrepareMaintenanceSources(ctx, admission, j, "delete")
		if prepareErr != nil {
			return prepareErr
		}
		if err = projection.ensureForCleanup(ctx, tx, admission, j); err != nil {
			return err
		}
		if err = projection.remove(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM maintenance_jobs WHERE job_id=? AND state IN ('succeeded','cancelled','failed')`, j.ID); err != nil {
			return err
		}
	}
	return nil
}

func maintenanceQuota(ctx context.Context, tx *sql.Tx, principal string, charge int) error {
	var ownerCount, ownerBytes, allCount, allBytes int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(accounted_bytes),0) FROM maintenance_jobs WHERE principal=?`, principal).Scan(&ownerCount, &ownerBytes); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(accounted_bytes),0) FROM maintenance_jobs`).Scan(&allCount, &allBytes); err != nil {
		return err
	}
	if maintenanceQuotaExceeded(ownerCount, ownerBytes, allCount, allBytes, charge) {
		return domain.Fail("capacity_exceeded", "maintenance queue is full")
	}
	return nil
}

// EnqueueMaintenance resolves policy inside the write transaction. A duplicate
// key never creates a second job; a changed canonical request is a conflict.
func (s *Store) EnqueueMaintenance(ctx context.Context, principal string, raw maintenance.Request, registry *maintenance.Registry, admission scopepolicy.Admission) (maintenance.Receipt, error) {
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return maintenance.Receipt{}, err
	}
	defer transaction.close()
	tx := transaction.tx
	now := time.Now().UTC()
	receipt, decision, err := s.enqueueMaintenanceDecisionInTx(ctx, tx, principal, raw, registry, admission, now, now)
	if err != nil {
		return maintenance.Receipt{}, err
	}
	if _, err = transaction.arm(decision.ExpiresAt); err != nil {
		return maintenance.Receipt{}, err
	}
	if maintenanceCommitSeam != nil {
		maintenanceCommitSeam("enqueue_before_commit")
	}
	if err = transaction.commit(); err != nil {
		return maintenance.Receipt{}, err
	}
	if maintenanceCommitSeam != nil {
		maintenanceCommitSeam("enqueue_after_commit")
	}
	return receipt, nil
}

// The caller owns the authority/transaction fence. Temporal dispatch can commit
// the queue admission and its durable receipt together without nested writes.
func (s *Store) enqueueMaintenanceInTx(ctx context.Context, tx *sql.Tx, principal string, raw maintenance.Request, registry *maintenance.Registry, admission scopepolicy.Admission, now, eligible time.Time) (maintenance.Receipt, error) {
	receipt, _, err := s.enqueueMaintenanceDecisionInTx(ctx, tx, principal, raw, registry, admission, now, eligible)
	return receipt, err
}

func (s *Store) enqueueMaintenanceDecisionInTx(ctx context.Context, tx *sql.Tx, principal string, raw maintenance.Request, registry *maintenance.Registry, admission scopepolicy.Admission, now, eligible time.Time) (maintenance.Receipt, scopepolicy.Decision, error) {
	var zero maintenance.Receipt
	if !scopepolicy.Text(principal) || len(principal) > 256 {
		return zero, scopepolicy.Decision{}, domain.Invalid("authenticated principal is required")
	}
	r, canonical, err := canonicalMaintenance(raw)
	if err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	charge := maintenanceCharge(principal, r)
	if charge > 98304 {
		return zero, scopepolicy.Decision{}, domain.Invalid("maintenance request exceeds storage bound")
	}
	decision, err := s.maintenanceAuthority(ctx, tx, principal, r, "write", "get", time.Now().UTC())
	if err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	var old maintenanceRow
	err = tx.QueryRowContext(ctx, `SELECT job_id,fingerprint,state,attempts FROM maintenance_jobs WHERE principal=? AND handler=? AND handler_version=? AND idempotency_key=?`, principal, r.Handler, r.HandlerVersion, r.IdempotencyKey).Scan(&old.ID, &old.Fingerprint, &old.State, &old.Attempts)
	exists := err == nil
	if exists {
		if err = erasureIdentityAvailable(ctx, tx, "maintenance_job", old.ID); err != nil {
			return zero, scopepolicy.Decision{}, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return zero, scopepolicy.Decision{}, err
	}
	if err = admitAuthorization(ctx, admission, struct {
		Principal string              `json:"principal"`
		Request   maintenance.Request `json:"request"`
	}{principal, r}); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	if exists {
		if old.Fingerprint != maintenanceFingerprint(canonical) {
			return zero, scopepolicy.Decision{}, domain.Fail("conflict", "maintenance idempotency key has different input")
		}
		return maintenance.Receipt{JobID: old.ID, State: old.State, Attempts: old.Attempts}, decision, nil
	}
	// A retry of an accepted request remains idempotent during a handler outage.
	// Only a new admission needs the live process capability.
	capability, live := registry.Live(r.Handler, r.HandlerVersion, r.Scopes, time.Now().UTC())
	if !live || capability.Handler.Validate(ctx, r.DependencyToken) != nil {
		return zero, scopepolicy.Decision{}, domain.Fail("unavailable", "maintenance handler is unavailable")
	}
	if capability.ExpiresAt.Before(decision.ExpiresAt) {
		decision.ExpiresAt = capability.ExpiresAt
	}
	if err = cleanupMaintenance(ctx, tx, admission, now); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	if err = maintenanceQuota(ctx, tx, principal, charge); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	id, err := newIntakeID()
	if err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	selector, scopes, sources := maintenanceJSON(r.Selector), maintenanceJSON(r.Scopes), maintenanceJSON(r.Sources)
	if len(selector) > 2048 || len(scopes) > 2048 || len(sources) > 4096 {
		return zero, scopepolicy.Decision{}, domain.Invalid("maintenance metadata exceeds storage bound")
	}
	j := maintenanceRow{ID: id, Principal: principal, Selector: selector, Scopes: scopes, Handler: r.Handler, Version: r.HandlerVersion, Key: r.IdempotencyKey, Fingerprint: maintenanceFingerprint(canonical), Sources: sources, Token: r.DependencyToken, Input: string(r.Input), Priority: r.Priority, State: "pending", Created: now.UnixMicro(), Eligible: eligible.UnixMicro(), Accounted: charge}
	if err = admitAuthorization(ctx, admission, struct {
		Action string         `json:"action"`
		Job    maintenanceRow `json:"job"`
	}{"enqueue_maintenance_job", j}); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	projection, err := erasureBasisPrepareMaintenanceSources(ctx, admission, j, "insert")
	if err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO maintenance_jobs (`+maintenanceColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, j.ID, j.Principal, j.Selector, j.Scopes, j.Handler, j.Version, j.Key, j.Fingerprint, j.Sources, j.Token, j.Input, j.Priority, j.State, j.Attempts, j.Created, j.Eligible, nil, nil, nil, nil, nil, j.Accounted)
	if err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	if err = projection.insert(ctx, tx); err != nil {
		return zero, scopepolicy.Decision{}, err
	}
	return maintenance.Receipt{JobID: id, State: "pending"}, decision, nil
}

func maintenanceRowByID(ctx context.Context, tx *sql.Tx, id string) (maintenanceRow, error) {
	if err := erasureIdentityAvailable(ctx, tx, "maintenance_job", id); err != nil {
		return maintenanceRow{}, err
	}
	j, err := scanMaintenance(tx.QueryRowContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE job_id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return j, maintenanceUnavailable()
	}
	return j, err
}

func maintenanceNext(j maintenanceRow, state, code string, now time.Time) maintenanceRow {
	j.State = state
	j.LeaseUntil = sql.NullInt64{}
	j.LeaseToken = sql.NullString{}
	j.Result = sql.NullString{}
	j.TerminalCode = sql.NullString{}
	j.Finished = sql.NullInt64{}
	if state == "pending" {
		minutes := 1 << max(0, j.Attempts-1)
		if minutes > 8 {
			minutes = 8
		}
		j.Eligible = now.Add(time.Duration(minutes) * time.Minute).UnixMicro()
	} else {
		j.Finished = sql.NullInt64{Int64: now.UnixMicro(), Valid: true}
		j.TerminalCode = sql.NullString{String: code, Valid: true}
	}
	return j
}

func maintenanceTransition(ctx context.Context, tx *sql.Tx, old, next maintenanceRow, admission scopepolicy.Admission) error {
	if err := erasureIdentityAvailable(ctx, tx, "maintenance_job", old.ID); err != nil {
		return err
	}
	if err := admitMaintenanceRow(ctx, admission, "transition_maintenance_job", next); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE maintenance_jobs SET state=?,attempts=?,eligible_at=?,lease_until=?,lease_token=?,result=?,terminal_code=?,finished_at=? WHERE job_id=? AND state=? AND attempts=?`, next.State, next.Attempts, next.Eligible, next.LeaseUntil, next.LeaseToken, next.Result, next.TerminalCode, next.Finished, next.ID, old.State, old.Attempts)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.Fail("conflict", "maintenance transition lost")
	}
	return nil
}

// CancelMaintenance exposes the same unavailable response for unknown, hidden,
// and other-owner IDs. Authority is checked before any row transition.
func (s *Store) CancelMaintenance(ctx context.Context, principal, id string, admission scopepolicy.Admission) (maintenance.Receipt, error) {
	var zero maintenance.Receipt
	if !scopepolicy.Text(principal) || domain.ValidateID(id) != nil {
		return zero, maintenanceUnavailable()
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	j, err := maintenanceRowByID(ctx, tx, id)
	if err != nil || j.Principal != principal {
		return zero, maintenanceUnavailable()
	}
	r, err := j.request()
	if err != nil {
		return zero, err
	}
	if _, err = s.maintenanceAuthority(ctx, tx, principal, r, "write", "write", time.Now().UTC()); err != nil {
		return zero, maintenanceUnavailable()
	}
	if j.State == "succeeded" || j.State == "failed" || j.State == "cancelled" {
		return maintenance.Receipt{JobID: id, State: j.State, Attempts: j.Attempts}, nil
	}
	next := maintenanceNext(j, "cancelled", "cancelled", time.Now().UTC())
	if err = maintenanceTransition(ctx, tx, j, next, admission); err != nil {
		return zero, err
	}
	if err = cleanupMaintenance(ctx, tx, admission, time.Now().UTC()); err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return maintenance.Receipt{JobID: id, State: "cancelled", Attempts: j.Attempts}, nil
}

// DeliverMaintenance publishes a result only while a current get decision for
// every stored scope and source is fenced through the actual sink.
func (s *Store) DeliverMaintenance(ctx context.Context, principal, id string, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("maintenance sink is required")
	}
	if !scopepolicy.Text(principal) || domain.ValidateID(id) != nil {
		return maintenanceUnavailable()
	}
	ctx, cancel := knowledgeContext(ctx)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	j, err := maintenanceRowByID(ctx, tx, id)
	if err != nil || j.Principal != principal {
		return maintenanceUnavailable()
	}
	r, err := j.request()
	if err != nil {
		return err
	}
	decision, err := s.maintenanceAuthority(ctx, tx, principal, r, "get", "get", time.Now().UTC())
	if err != nil {
		return maintenanceUnavailable()
	}
	ctx, err = transaction.arm(decision.ExpiresAt)
	if err != nil {
		return maintenanceUnavailable()
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, tx); err != nil {
		return maintenanceUnavailable()
	}
	result := maintenance.Result{Receipt: maintenance.Receipt{JobID: j.ID, State: j.State, Attempts: j.Attempts}, TerminalCode: j.TerminalCode.String}
	if j.Result.Valid {
		var consolidationJob int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM consolidation_plans WHERE job_id=? AND principal=?`, j.ID, principal).Scan(&consolidationJob); err != nil {
			return err
		}
		// Consolidation content has an additional live configuration fence in typed delivery.
		// Generic queue status remains available, but cannot bypass that publication boundary.
		if consolidationJob == 0 {
			result.Result = json.RawMessage(j.Result.String)
		}
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return maintenanceUnavailable()
	}
	// Assertion corrections do not advance the policy epoch. Keep the reserved
	// connection and transaction until the synchronous publication completes.
	if err = sink(payload); err != nil {
		return transaction.contextError(err)
	}
	if err = transaction.check(); err != nil {
		return maintenanceUnavailable()
	}
	return access.currentUsing(ctx, tx)
}

// MaintenanceStats counts only this owner's rows visible under the caller's
// current stats selector. Hidden rows are filtered before any count is formed.
func (s *Store) MaintenanceStats(ctx context.Context, principal string, selector *scopepolicy.Selector, sink func([]byte) error) error {
	if sink == nil {
		return domain.Invalid("maintenance sink is required")
	}
	if !scopepolicy.Text(principal) || selector == nil {
		return domain.Invalid("maintenance stats selector is required")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	asOf := time.Now().UTC()
	base, err := snapshot.Resolve(principal, selector, "stats", asOf)
	if err != nil {
		return err
	}
	if len(base.Grants) == 0 {
		return domain.Fail("policy_rejected", "maintenance stats unavailable")
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE principal=?`+erasureMaintenanceAvailableSQL+` ORDER BY job_id LIMIT ?`, principal, maintenanceOwnerJobs+1)
	if err != nil {
		return err
	}
	var jobs []maintenanceRow
	for rows.Next() {
		j, e := scanMaintenance(rows)
		if e != nil {
			rows.Close()
			return e
		}
		jobs = append(jobs, j)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if len(jobs) > maintenanceOwnerJobs {
		return domain.Fail("capacity_exceeded", "maintenance stats bound exceeded")
	}
	var stats maintenance.Stats
	for _, j := range jobs {
		r, e := j.request()
		if e != nil {
			return e
		}
		r.Selector = selector
		decision, authorityErr := s.maintenanceAuthorityWithSnapshot(ctx, tx, principal, r, "stats", "stats", asOf, &snapshot)
		if authorityErr != nil {
			if !maintenanceStaleAuthority(authorityErr) {
				return authorityErr
			}
			continue
		}
		if decision.ExpiresAt.Before(base.ExpiresAt) {
			base.ExpiresAt = decision.ExpiresAt
		}
		switch j.State {
		case "pending":
			stats.Pending++
		case "running":
			stats.Running++
		case "succeeded":
			stats.Succeeded++
		case "cancelled":
			stats.Cancelled++
		case "failed":
			stats.Failed++
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	access := &authorizedAccess{store: s, decision: base}
	if err = access.current(ctx); err != nil {
		return err
	}
	payload, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	return sink(payload)
}

// ClaimMaintenance performs recovery and chooses at most one job. A recovered
// lease uses the attempt already charged by its prior claim. No handler runs in
// this transaction, and a missing process capability is never a queued grant.
func (s *Store) ClaimMaintenance(ctx context.Context, registry *maintenance.Registry, admission scopepolicy.Admission, now time.Time) (maintenance.Work, bool, error) {
	var zero maintenance.Work
	if now.IsZero() {
		return zero, false, domain.Invalid("claim time is required")
	}
	now = now.UTC()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, false, err
	}
	defer transaction.close()
	tx := transaction.tx
	var expiry time.Time
	commit := func() error {
		if expiry.IsZero() {
			return tx.Commit() // recovery/cancellation without an execution grant
		}
		if _, err := transaction.arm(expiry); err != nil {
			return err
		}
		return transaction.commit()
	}
	running, err := tx.QueryContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance_jobs WHERE state='running'`+erasureMaintenanceAvailableSQL+` ORDER BY lease_until,job_id LIMIT 2`)
	if err != nil {
		return zero, false, err
	}
	var active []maintenanceRow
	for running.Next() {
		j, e := scanMaintenance(running)
		if e != nil {
			running.Close()
			return zero, false, e
		}
		active = append(active, j)
	}
	err = running.Err()
	running.Close()
	if err != nil {
		return zero, false, err
	}
	if len(active) > 1 {
		return zero, false, domain.Fail("conflict", "multiple maintenance leases are active")
	}
	if len(active) == 1 {
		j := active[0]
		if j.LeaseUntil.Int64 > now.UnixMicro() {
			return zero, false, nil
		}
		state, code := "pending", ""
		if j.Attempts >= 5 {
			state, code = "failed", "retry_exhausted"
		}
		next := maintenanceNext(j, state, code, now)
		if err = maintenanceTransition(ctx, tx, j, next, admission); err != nil {
			return zero, false, err
		}
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, false, err
	}
	// One bounded batch is examined per call. An unavailable capability or
	// validator is deferred without an attempt, so it cannot pin the head.
	// Effective priority ages; one grouped pass gives principal rotation.
	rows, err := tx.QueryContext(ctx, `WITH last_claim AS (SELECT principal,MAX(eligible_at) AS at FROM maintenance_jobs WHERE attempts>0 GROUP BY principal)
		SELECT `+maintenanceJoinedColumns+` FROM maintenance_jobs j LEFT JOIN last_claim lc ON lc.principal=j.principal
		WHERE j.state='pending' AND j.eligible_at<=?`+erasureMaintenanceJoinedAvailableSQL+`
		ORDER BY MIN(3,j.priority+MAX(0,(?-j.created_at)/60000000)) DESC, COALESCE(lc.at,0),j.created_at,j.job_id LIMIT 32`, now.UnixMicro(), now.UnixMicro())
	if err != nil {
		return zero, false, err
	}
	var pending []maintenanceRow
	for rows.Next() {
		j, e := scanMaintenance(rows)
		if e != nil {
			rows.Close()
			return zero, false, e
		}
		pending = append(pending, j)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, false, err
	}
	for _, j := range pending {
		r, e := j.request()
		if e != nil {
			return zero, false, e
		}
		capability, live := registry.Live(j.Handler, j.Version, r.Scopes, time.Now().UTC())
		if !live {
			next := j
			next.Eligible = now.Add(30 * time.Second).UnixMicro()
			if e = maintenanceTransition(ctx, tx, j, next, admission); e != nil {
				return zero, false, e
			}
			continue
		}
		decision, authorityErr := s.maintenanceAuthorityWithSnapshot(ctx, tx, j.Principal, r, "write", "get", time.Now().UTC(), &snapshot)
		if authorityErr != nil {
			if !maintenanceStaleAuthority(authorityErr) {
				return zero, false, authorityErr
			}
			next := maintenanceNext(j, "cancelled", "stale", now)
			if e = maintenanceTransition(ctx, tx, j, next, admission); e != nil {
				return zero, false, e
			}
			continue
		}
		if capability.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = capability.ExpiresAt
		}
		if expiry.IsZero() || decision.ExpiresAt.Before(expiry) {
			expiry = decision.ExpiresAt
		}
		configErr := capability.Handler.Validate(ctx, j.Token)
		if configErr == nil {
			configErr = s.consolidationJobCurrent(ctx, tx, j, registry)
		}
		access := &authorizedAccess{store: s, decision: decision}
		if e = access.currentUsing(ctx, tx); e != nil {
			return zero, false, e
		}
		if configErr != nil {
			if errors.Is(configErr, maintenance.ErrDependencyChanged) {
				next := maintenanceNext(j, "cancelled", "stale", now)
				if e = maintenanceTransition(ctx, tx, j, next, admission); e != nil {
					return zero, false, e
				}
			} else {
				next := j
				next.Eligible = now.Add(30 * time.Second).UnixMicro()
				if e = maintenanceTransition(ctx, tx, j, next, admission); e != nil {
					return zero, false, e
				}
			}
			continue
		}
		token, e := newIntakeID()
		if e != nil {
			return zero, false, e
		}
		next := j
		next.State = "running"
		next.Attempts++
		next.Eligible = now.UnixMicro()
		next.LeaseUntil = sql.NullInt64{Int64: now.Add(maintenance.LeaseDuration).UnixMicro(), Valid: true}
		next.LeaseToken = sql.NullString{String: token, Valid: true}
		if e = maintenanceTransition(ctx, tx, j, next, admission); e != nil {
			return zero, false, e
		}
		if maintenanceCommitSeam != nil {
			maintenanceCommitSeam("claim_before_commit")
		}
		if e = commit(); e != nil {
			return zero, false, e
		}
		if maintenanceCommitSeam != nil {
			maintenanceCommitSeam("claim_after_commit")
		}
		return maintenance.Work{JobID: j.ID, LeaseToken: token, Principal: j.Principal, Handler: j.Handler, HandlerVersion: j.Version, DependencyToken: j.Token, Scopes: r.Scopes, Input: r.Input}, true, nil
	}
	if err = commit(); err != nil {
		return zero, false, err
	}
	return zero, false, nil
}

// FinishMaintenance rechecks the exact lease, current authority, source
// revisions and dependency token before storing any handler output. A late or
// cancelled lease cannot complete a job.
func (s *Store) FinishMaintenance(ctx context.Context, work maintenance.Work, output json.RawMessage, runErr error, registry *maintenance.Registry, admission scopepolicy.Admission, now time.Time) error {
	if domain.ValidateID(work.JobID) != nil || domain.ValidateID(work.LeaseToken) != nil || now.IsZero() {
		return domain.Invalid("valid maintenance lease is required")
	}
	now = now.UTC()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	j, err := maintenanceRowByID(ctx, tx, work.JobID)
	if err != nil {
		return maintenanceUnavailable()
	}
	if j.State != "running" || !j.LeaseToken.Valid || j.LeaseToken.String != work.LeaseToken || j.Principal != work.Principal || j.Handler != work.Handler || j.Version != work.HandlerVersion || j.Token != work.DependencyToken || !j.LeaseUntil.Valid || now.UnixMicro() >= j.LeaseUntil.Int64 || time.Now().UTC().UnixMicro() >= j.LeaseUntil.Int64 {
		return domain.Fail("lease_lost", "maintenance lease is no longer current")
	}
	r, err := j.request()
	if err != nil {
		return err
	}
	capability, live := registry.Live(j.Handler, j.Version, r.Scopes, time.Now().UTC())
	decision, authorityErr := s.maintenanceAuthority(ctx, tx, j.Principal, r, "write", "get", time.Now().UTC())
	if authorityErr != nil && !maintenanceStaleAuthority(authorityErr) {
		return authorityErr
	}
	if authorityErr == nil {
		leaseExpires := time.UnixMicro(j.LeaseUntil.Int64)
		if leaseExpires.Before(decision.ExpiresAt) {
			decision.ExpiresAt = leaseExpires
		}
		if live && capability.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = capability.ExpiresAt
		}
		ctx, err = transaction.arm(decision.ExpiresAt)
		if err != nil {
			return err
		}
	}
	configErr := error(nil)
	if live {
		configErr = capability.Handler.Validate(ctx, j.Token)
		if configErr == nil && authorityErr == nil {
			configErr = s.consolidationJobCurrent(ctx, tx, j, registry)
		}
	}
	if live && authorityErr == nil && configErr == nil && runErr == nil && json.Valid(output) && len(output) > 0 && len(output) <= maintenance.MaxResultBytes {
		runErr = validateConsolidationResult(ctx, tx, j, output)
	}
	var next maintenanceRow
	if !live || authorityErr != nil || errors.Is(configErr, maintenance.ErrDependencyChanged) {
		next = maintenanceNext(j, "cancelled", "stale", now)
	} else if configErr != nil || runErr != nil || !json.Valid(output) || len(output) == 0 || len(output) > maintenance.MaxResultBytes {
		state, code := "pending", ""
		if j.Attempts >= 5 {
			state, code = "failed", "handler_failed"
		}
		next = maintenanceNext(j, state, code, now)
	} else {
		if err = admitAuthorization(ctx, admission, struct {
			Action string          `json:"action"`
			JobID  string          `json:"job_id"`
			Result json.RawMessage `json:"result"`
		}{"maintenance_result", j.ID, output}); err != nil {
			return err
		}
		if err = s.retainConsolidationResult(ctx, tx, j, output, admission); err != nil {
			return err
		}
		next = j
		next.State = "succeeded"
		next.LeaseUntil = sql.NullInt64{}
		next.LeaseToken = sql.NullString{}
		next.Result = sql.NullString{String: string(output), Valid: true}
		next.Finished = sql.NullInt64{Int64: now.UnixMicro(), Valid: true}
	}
	if err = maintenanceTransition(ctx, tx, j, next, admission); err != nil {
		return err
	}
	if err = cleanupMaintenance(ctx, tx, admission, now); err != nil {
		return err
	}
	if maintenanceCommitSeam != nil {
		maintenanceCommitSeam("finish_before_commit")
	}
	if authorityErr == nil {
		err = transaction.commit()
	} else {
		err = tx.Commit() // stale-source cancellation stores no handler result
	}
	if err != nil {
		return err
	}
	if maintenanceCommitSeam != nil {
		maintenanceCommitSeam("finish_after_commit")
	}
	return nil
}
