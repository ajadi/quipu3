package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ReplayAuthorizedWrite looks up the write created under a client-chosen
// command identity (c.EventID, the canonical creation event's identity).
// found is false when the identity is unused. When it is used, the first
// write's receipt {object_id, revision 1} is returned only if the caller can
// still read that memory and c is the same write: the same atom fields apart
// from the server-chosen ID and time, the same initial memberships, reason,
// relation type, endpoints, and the requested sources inside its recorded
// source closure. Anything else is one non-disclosing conflict. Nothing is
// written; the receipt is rebuilt from immutable rows, so it does not change
// when the memory is later revised.
func (s *Store) ReplayAuthorizedWrite(ctx context.Context, principal string, selector *scopepolicy.Selector, c scopepolicy.Creation) (scopepolicy.Receipt, bool, error) {
	var zero scopepolicy.Receipt
	if domain.ValidateSoloID(c.EventID) != nil {
		return zero, false, domain.Invalid("write command identity must be a lowercase UUID")
	}
	bound := domain.Fail("conflict", "this command_id already names a different write")
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	var atomID, kind, command, payload string
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT atom_id,atom_revision,kind,command_id,payload FROM events WHERE id=?`, c.EventID).Scan(&atomID, &revision, &kind, &command, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, ctx.Err()
	}
	if err != nil {
		return zero, true, err
	}
	if kind != "created" || revision != 1 || command != c.EventID || erasureIdentityAvailable(ctx, tx, "atom", atomID) != nil {
		return zero, true, bound
	}
	if err = tx.Commit(); err != nil {
		return zero, true, err
	}
	// Read authority over the first write precedes any comparison of it.
	access, err := s.Authorize(ctx, principal, selector, "get")
	if err != nil {
		return zero, true, err
	}
	a, ok := access.(*authorizedAccess)
	if !ok {
		return zero, true, bound
	}
	if _, ok = a.decision.Permissions[atomID]; !ok {
		return zero, true, bound
	}
	same, err := s.sameAuthorizedWrite(ctx, principal, atomID, payload, c)
	if err != nil {
		return zero, true, err
	}
	if !same {
		return zero, true, bound
	}
	return scopepolicy.Receipt{ObjectID: atomID, Revision: 1}, true, ctx.Err()
}

func (s *Store) sameAuthorizedWrite(ctx context.Context, principal, atomID, payload string, c scopepolicy.Creation) (bool, error) {
	var first domain.Atom
	if json.Unmarshal([]byte(payload), &first) != nil {
		return false, nil
	}
	want := c.Atom
	want.Scope = domain.Scope{Mode: "global"}
	want.ID, want.CreatedAt, want.UpdatedAt = first.ID, first.CreatedAt, first.UpdatedAt
	a, err := json.Marshal(first)
	if err != nil {
		return false, err
	}
	b, err := json.Marshal(want)
	if err != nil {
		return false, err
	}
	if string(a) != string(b) {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT scope_id,actor,reason FROM atom_memberships WHERE atom_id=? AND revision=1 ORDER BY scope_id`, atomID)
	if err != nil {
		return false, err
	}
	var scopes []string
	same := true
	for rows.Next() {
		var scope, actor, reason string
		if err = rows.Scan(&scope, &actor, &reason); err != nil {
			rows.Close()
			return false, err
		}
		scopes = append(scopes, scope)
		same = same && actor == principal && reason == c.Reason
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	requested := slices.Clone(c.Memberships)
	slices.Sort(requested)
	if !same || !slices.Equal(scopes, slices.Compact(requested)) {
		return false, nil
	}
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT guard FROM object_guards WHERE atom_id=? AND revision=1`, atomID).Scan(&raw); err != nil {
		return false, err
	}
	// Creation records an untyped relation as related_to.
	relation := c.RelationType
	if len(c.Endpoints) == 2 && relation == "" {
		relation = "related_to"
	}
	var guard scopepolicy.Guard
	if json.Unmarshal([]byte(raw), &guard) != nil || guard.RelationType != relation || !slices.Equal(guard.Endpoints, c.Endpoints) {
		return false, nil
	}
	recorded := map[string]int64{}
	for _, source := range guard.Sources {
		recorded[source.ID] = source.Revision
	}
	for _, id := range c.Sources {
		if _, ok := recorded[id]; !ok {
			return false, nil
		}
	}
	for _, source := range c.Dependencies {
		if revision, ok := recorded[source.ID]; !ok || revision != source.Revision {
			return false, nil
		}
	}
	return true, ctx.Err()
}
