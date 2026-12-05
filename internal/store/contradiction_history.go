package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func (a *authorizedAccess) contradictionHistory(ctx context.Context, tx *sql.Tx, event *scopepolicy.Historical, atom domain.Atom, correlation string) (bool, error) {
	var principal, command, participant, other, relation string
	err := tx.QueryRowContext(ctx, "SELECT principal,command_id,atom_id,other_atom_id,relation_id FROM contradiction_participant_events WHERE event_id=?", event.ID).Scan(&principal, &command, &participant, &other, &relation)
	if errors.Is(err, sql.ErrNoRows) {
		return false, domain.Fail("policy_unavailable", "historical event guard is unavailable")
	}
	if err != nil {
		return false, err
	}
	c, err := readContradiction(tx.QueryRowContext(ctx, "SELECT "+contradictionColumns+" FROM contradiction_commands WHERE principal=? AND command_id=?", principal, command))
	if err != nil {
		return false, domain.Fail("policy_unavailable", "historical command binding is unavailable")
	}
	r := c.Receipt
	left := participant == r.LeftID && other == r.RightID && atom.Revision == r.LeftRevision && event.ID == c.LeftEvent
	right := participant == r.RightID && other == r.LeftID && atom.Revision == r.RightRevision && event.ID == c.RightEvent
	guard := a.snapshot.Objects[r.RelationID].Guard
	if atom.ID != participant || relation != r.RelationID || correlation != r.CorrelationID || event.OccurredAt.UnixMicro() != c.Recorded || !left && !right || guard.RelationType != "contradicts" || !slices.Equal(guard.Endpoints, []string{r.LeftID, r.RightID}) {
		return false, domain.Fail("policy_unavailable", "historical event binding differs")
	}
	for _, id := range []string{participant, other, relation} {
		if _, ok := a.decision.Permissions[id]; !ok {
			return false, nil
		}
	}
	event.CorrelationID, event.RelationID, event.OtherAtomID = correlation, relation, other
	return true, nil
}

func (a *authorizedAccess) contradictionBasis(ctx context.Context, record *scopepolicy.Record) error {
	if record.RelationType != "contradicts" {
		return nil
	}
	c, err := readContradiction(a.store.db.QueryRowContext(ctx, "SELECT "+contradictionColumns+" FROM contradiction_commands WHERE relation_id=?", record.Atom.ID))
	if errors.Is(err, sql.ErrNoRows) {
		record.BasisState = "unmanaged"
		return nil
	}
	if err != nil {
		return err
	}
	r := c.Receipt
	if !slices.Equal(record.Endpoints, []string{r.LeftID, r.RightID}) {
		return domain.Fail("policy_unavailable", "contradiction relation binding differs")
	}
	record.BasisState = "current"
	if a.snapshot.Objects[r.LeftID].Revision != r.LeftRevision || a.snapshot.Objects[r.RightID].Revision != r.RightRevision {
		record.BasisState = "basis_revised"
	}
	return nil
}
