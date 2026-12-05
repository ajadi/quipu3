package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func valueNotFound() error { return domain.Fail("not_found", "object not found") }

// ReviseValue keeps authorization, admission and all three durable rows within
// one authority and SQLite transaction fence. The request cannot rewrite the
// original source act, evidence dependencies or membership.
func (s *Store) ReviseValue(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.ValueRevision, eventID string, admit scopepolicy.Admission) (_ scopepolicy.Receipt, retErr error) {
	defer func() { s.recordAuthorizationDenial(retErr) }()
	var zero scopepolicy.Receipt
	var err error
	request, err = domain.NormalizeValueRevision(request)
	if err != nil {
		return zero, err
	}
	if !scopepolicy.Text(principal) || domain.ValidateID(eventID) != nil || admit == nil {
		return zero, domain.Invalid("value revision requires trusted actor, event and admission")
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, err
	}
	decision, err := snapshot.Resolve(principal, selector, "write", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	receipt, err := s.reviseValueUsing(ctx, tx, principal, decision, request, eventID, admit)
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	return receipt, nil
}

// reviseValueUsing owns no commit; callers retain the authority lock and transaction.
func (s *Store) reviseValueUsing(ctx context.Context, tx *sql.Tx, principal string, decision scopepolicy.Decision, request domain.ValueRevision, eventID string, admit scopepolicy.Admission, mutated ...func() error) (scopepolicy.Receipt, error) {
	var zero scopepolicy.Receipt
	permission, visible := decision.Permissions[request.ObjectID]
	if !visible || permission.ProvenanceState != "available" || len(permission.Witnesses) == 0 {
		return zero, valueNotFound()
	}
	atom, err := scanAtom(tx.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", request.ObjectID))
	if errors.Is(err, sql.ErrNoRows) {
		return zero, valueNotFound()
	}
	if err != nil {
		return zero, err
	}
	if atom.Revision != request.ExpectedRevision {
		return zero, domain.Fail("conflict", "atom revision changed")
	}
	if atom.Status != "active" {
		return zero, domain.Fail("conflict", "only active atoms can receive value revisions")
	}
	atom.Tags, err = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", atom.ID)
	if err != nil {
		return zero, err
	}
	atom.Value, err = readValueProfile(ctx, tx, atom.ID)
	if err != nil {
		return zero, err
	}
	if atom.Value.RecurrenceRoots != nil {
		return zero, domain.Fail("policy_rejected", "internally evidenced recurrence requires its own revision surface")
	}
	if atom.Value.Revision == int64(^uint64(0)>>1) {
		return zero, domain.Invalid("value profile revision limit reached")
	}
	profile := atom.Value
	profile.Revision++
	profile.Durability = request.Value.Durability
	profile.Utility = request.Value.Utility
	profile.FreshnessObservedAt = request.Value.FreshnessObservedAt
	profile.Authority = "authenticated_caller"
	profile.Actor = principal
	profile.Evidence = request.Evidence
	if request.Importance != nil {
		atom.Importance = *request.Importance
		profile.ImportanceOrigin = "caller_asserted"
	}
	if err = profile.Validate(); err != nil {
		return zero, err
	}
	atom.Value = profile
	atom.Confidence = request.Confidence
	atom.ValidFrom, atom.ValidUntil = request.ValidFrom, request.ValidUntil
	atom.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	atom.Revision++
	payload, err := json.Marshal(atom)
	if err != nil {
		return zero, err
	}
	profileRaw, err := json.Marshal(profile)
	if err != nil {
		return zero, err
	}
	candidate := struct {
		Atom           domain.Atom `json:"atom"`
		EventID        string      `json:"event_id"`
		CommandID      string      `json:"command_id"`
		EventKind      string      `json:"event_kind"`
		PayloadVersion int         `json:"payload_version"`
	}{atom, eventID, eventID, "updated", 1}
	if err = admitAuthorization(ctx, admit, candidate); err != nil {
		return zero, err
	}
	// The target atom's UPDATE trigger advances the policy epoch. Check the
	// current lease immediately before that write while the authority lock
	// prevents any competing policy mutation.
	if err = (&authorizedAccess{store: s, decision: decision}).currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	changed, err := tx.ExecContext(ctx, `UPDATE atoms SET importance=?,confidence=?,valid_from=?,valid_until=?,updated_at=?,revision=? WHERE id=? AND revision=? AND authorization_model='scope-policy-v1'`, atom.Importance, atom.Confidence, micros(atom.ValidFrom), micros(atom.ValidUntil), atom.UpdatedAt.UnixMicro(), atom.Revision, atom.ID, request.ExpectedRevision)
	if err != nil {
		return zero, err
	}
	n, err := changed.RowsAffected()
	if err != nil || n != 1 {
		return zero, domain.Fail("conflict", "atom revision changed")
	}
	changed, err = tx.ExecContext(ctx, "UPDATE atom_value_profiles SET profile=? WHERE atom_id=?", string(profileRaw), atom.ID)
	if err != nil {
		return zero, err
	}
	n, err = changed.RowsAffected()
	if err != nil || n != 1 {
		return zero, domain.Fail("storage_error", "value profile row is unavailable")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,'updated',?,1,?)`, eventID, eventID, atom.Scope.Key(), atom.ID, atom.Revision, atom.UpdatedAt.UnixMicro(), string(payload)); err != nil {
		return zero, err
	}
	// A caller's guarded admission must enter its exact post-mutation epoch before
	// admitting the historical authority record in this same transaction.
	for _, hook := range mutated {
		if hook != nil {
			if err = hook(); err != nil {
				return zero, err
			}
		}
	}
	if err = s.captureSoloEventAuthority(ctx, tx, eventID, func(candidate any) error {
		return admitAuthorization(ctx, admit, candidate)
	}); err != nil {
		return zero, err
	}
	post := decision
	post.Epoch++
	if err = (&authorizedAccess{store: s, decision: post}).currentUsing(ctx, tx); err != nil {
		return zero, err
	}
	return scopepolicy.Receipt{ObjectID: atom.ID, Revision: atom.Revision}, nil
}
