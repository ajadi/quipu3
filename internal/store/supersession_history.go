package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func supersessionEndpoints(guard scopepolicy.Guard, oldID, newID string) bool {
	return guard.RelationType == "supersedes" && len(guard.Endpoints) == 2 &&
		guard.Endpoints[0] != guard.Endpoints[1] && slices.Contains(guard.Endpoints, oldID) && slices.Contains(guard.Endpoints, newID)
}

const supersessionMetadataColumns = `principal,command_id,relation_id,correlation_id,old_id,old_revision,new_id,new_revision,old_event,new_event,relation_event,recorded_at,change_sequence`

// The request contains protected reason/evidence. Read only identity metadata
// until the stored participants and relation have complete current authority.
func readSupersessionMetadata(row *sql.Row) (supersessionCommand, error) {
	return readSupersessionMetadataPrepared(row, nil)
}

func readSupersessionMetadataPrepared(row scanner, p *compositionPreparation) (c supersessionCommand, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			c = supersessionCommand{}
			retErr = err
		}
	}()
	r := &c.Receipt
	if err := row.Scan(&c.Principal, &r.CommandID, &r.RelationID, &r.CorrelationID, &r.OldID, &r.OldRevision, &r.NewID, &r.NewRevision, &c.OldEvent, &c.NewEvent, &c.EdgeEvent, &c.Recorded, &c.Sequence); err != nil {
		return c, err
	}
	if !scopepolicy.Text(c.Principal) || c.Sequence < 1 || r.OldRevision < 2 || r.NewRevision < 2 || domain.ValidateID(r.CommandID) != nil || domain.ValidateID(r.OldID) != nil || domain.ValidateID(r.NewID) != nil || r.OldID == r.NewID {
		return c, domain.Fail("policy_unavailable", "supersession metadata is unavailable")
	}
	seen := map[string]bool{}
	for _, id := range []string{r.RelationID, r.CorrelationID, c.OldEvent, c.NewEvent, c.EdgeEvent} {
		if domain.ValidateID(id) != nil || seen[id] || id == r.OldID || id == r.NewID {
			return c, domain.Fail("policy_unavailable", "supersession metadata is unavailable")
		}
		seen[id] = true
	}
	r.Version = domain.SupersessionVersion
	return c, nil
}

// Complete immutable metadata bindings do not require loading another object's
// historical body. Canonical bodies are checked only under their own authority.
func verifySupersession(ctx context.Context, q epochQuerier, snapshot scopepolicy.Snapshot, c supersessionCommand) error {
	return verifySupersessionPrepared(ctx, q, nil, snapshot, c)
}

func verifySupersessionPrepared(ctx context.Context, q epochQuerier, p *compositionPreparation, snapshot scopepolicy.Snapshot, c supersessionCommand) (retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {

			retErr = err
		}
	}()
	r := c.Receipt
	if !supersessionEndpoints(snapshot.Objects[r.RelationID].Guard, r.OldID, r.NewID) {
		return domain.Fail("policy_unavailable", "supersession relation binding differs")
	}
	for _, binding := range []struct {
		id, atom, other, kind, role string
		revision                    int64
	}{{c.OldEvent, r.OldID, r.NewID, "superseded", "old", r.OldRevision},
		{c.NewEvent, r.NewID, r.OldID, "updated", "new", r.NewRevision},
		{c.EdgeEvent, r.RelationID, "", "created", "", 1}} {
		var atomID, kind, correlation, scope, currentScope string
		var revision, recorded int64
		var version int
		err := compositionQueryRow(ctx, q, p, `SELECT e.atom_id,e.atom_revision,e.kind,e.command_id,e.occurred_at,e.payload_version,e.scope_key,a.scope_key FROM events e JOIN atoms a ON a.id=e.atom_id AND a.authorization_model='scope-policy-v1' WHERE e.id=?`, binding.id).Scan(&atomID, &revision, &kind, &correlation, &recorded, &version, &scope, &currentScope)
		if err != nil || version != 1 || atomID != binding.atom || revision != binding.revision || kind != binding.kind || correlation != r.CorrelationID || recorded != c.Recorded || scope != currentScope {
			return domain.Fail("policy_unavailable", "supersession event binding differs")
		}
		if binding.role == "" {
			continue
		}
		var principal, command, role, participant, other, relation string
		err = compositionQueryRow(ctx, q, p, "SELECT principal,command_id,role,atom_id,other_atom_id,relation_id FROM supersession_participant_events WHERE event_id=?", binding.id).Scan(&principal, &command, &role, &participant, &other, &relation)
		if err != nil || principal != c.Principal || command != r.CommandID || role != binding.role || participant != binding.atom || other != binding.other || relation != r.RelationID {
			return domain.Fail("policy_unavailable", "supersession participant binding differs")
		}
	}
	return nil
}

// A retained creation witness prevents missing managed metadata from being
// mistaken for an old unmanaged edge, including after ordinary edge revisions.
func supersessionCreation(ctx context.Context, q epochQuerier, id string) (string, error) {
	var event, kind, correlation, scope, currentScope string
	var version int
	err := q.QueryRowContext(ctx, `SELECT e.id,e.kind,e.command_id,e.payload_version,e.scope_key,a.scope_key FROM events e JOIN atoms a ON a.id=e.atom_id AND a.authorization_model='scope-policy-v1' WHERE e.atom_id=? AND e.atom_revision=1`, id).Scan(&event, &kind, &correlation, &version, &scope, &currentScope)
	if err != nil || version != 1 || domain.ValidateID(event) != nil || domain.ValidateID(correlation) != nil || scope != currentScope {
		return "", domain.Fail("policy_unavailable", "supersession creation witness is unavailable")
	}
	switch {
	case kind == "created" && event != correlation:
		return "managed", nil
	case kind == "created" && event == correlation:
		return "unmanaged", nil
	case kind == "adopted":
		var adopted int
		if err = q.QueryRowContext(ctx, "SELECT count(*) FROM cutover_decisions WHERE run_id=? AND target_key=? AND kind='object'", correlation, id).Scan(&adopted); err != nil || adopted == 0 || event != cutoverImportEventID(correlation, id) {
			return "", domain.Fail("policy_unavailable", "supersession adoption witness is unavailable")
		}
		return "unmanaged", nil
	default:
		return "", domain.Fail("policy_unavailable", "supersession creation witness is unavailable")
	}
}

// preflightCompositionRelation validates a permitted relation before its protected
// Atom or retrieval fields are loaded. Metadata is checked in the caller's read
// transaction; it does not create or extend the operation's authority.
func (a *authorizedAccess) preflightCompositionRelation(ctx context.Context, tx *sql.Tx, id string) (retErr error) {
	work, cancel, check, err := a.store.temporalMetadataContext(ctx, tx, a.decision)
	if err != nil {
		return err
	}
	defer cancel()
	defer func() { retErr = check(retErr) }()
	ctx = work
	// Discover immutable relation witnesses independently of its mutable guard.
	var witnessed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_commands WHERE relation_id=?)
 OR EXISTS(SELECT 1 FROM supersession_temporal_compositions WHERE json_extract(receipt,'$.supersession.relation_id')=?)
 OR EXISTS(SELECT 1 FROM supersession_temporal_notifications WHERE json_extract(notification,'$.supersession.receipt.relation_id')=?)`, id, id, id).Scan(&witnessed)
	if err != nil {
		return err
	}
	if !witnessed && a.snapshot.Objects[id].Guard.RelationType != "supersedes" {
		return nil
	}
	state, err := supersessionCreation(ctx, tx, id)
	if err != nil {
		return err
	}
	c, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", id))
	if errors.Is(err, sql.ErrNoRows) && state == "unmanaged" && !witnessed {
		return nil
	}
	if err != nil || state != "managed" {
		return domain.Fail("policy_unavailable", "supersession command binding is unavailable")
	}
	if err = verifySupersession(ctx, tx, a.snapshot, c); err != nil {
		return err
	}
	_, _, err = compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: c.Principal, commandID: c.Receipt.CommandID})
	return err
}

func (a *authorizedAccess) relationBasis(ctx context.Context, record *scopepolicy.Record) error {
	if record.RelationType != "supersedes" {
		return a.contradictionBasis(ctx, record)
	}
	state, err := supersessionCreation(ctx, a.store.db, record.Atom.ID)
	if err != nil {
		return err
	}
	c, err := readSupersessionMetadata(a.store.db.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE relation_id=?", record.Atom.ID))
	if errors.Is(err, sql.ErrNoRows) && state == "unmanaged" {
		record.BasisState = "unmanaged"
		return nil
	}
	if err != nil || state != "managed" {
		return domain.Fail("policy_unavailable", "supersession command binding is unavailable")
	}
	if err = verifySupersession(ctx, a.store.db, a.snapshot, c); err != nil {
		return err
	}
	r := c.Receipt
	// The authorization set is unordered; presentation follows immutable roles.
	record.Endpoints = []string{r.OldID, r.NewID}
	record.BasisState = "current"
	if a.snapshot.Objects[r.OldID].Revision != r.OldRevision || a.snapshot.Objects[r.NewID].Revision != r.NewRevision {
		record.BasisState = "basis_revised"
	}
	return nil
}

func (a *authorizedAccess) preflightSupersessionHistory(ctx context.Context, tx *sql.Tx, event *scopepolicy.Historical, atom domain.Atom, correlation string) (eligible bool, retErr error) {
	work, cancel, check, err := a.store.temporalMetadataContext(ctx, tx, a.decision)
	if err != nil {
		return false, err
	}
	defer cancel()
	defer func() {
		if err := check(retErr); err != nil {
			eligible, retErr = false, err
		}
	}()
	ctx = work
	managed := event.Kind == "superseded" || event.Kind == "updated" && event.ID != correlation
	var references int
	if event.Kind == "updated" {
		if err := tx.QueryRowContext(ctx, `SELECT
            (SELECT count(*) FROM supersession_participant_events WHERE event_id=?) +
            (SELECT count(*) FROM supersession_commands WHERE old_event=? OR new_event=?) +
            (SELECT count(*) FROM events WHERE command_id=? AND kind='superseded')`, event.ID, event.ID, event.ID, correlation).Scan(&references); err != nil {
			return false, err
		}
		managed = managed || references != 0
	}
	if event.Kind == "created" || event.Kind == "adopted" {
		if err := a.preflightCompositionRelation(ctx, tx, atom.ID); err != nil {
			return false, err
		}
		if a.snapshot.Objects[atom.ID].Guard.RelationType != "supersedes" {
			return true, nil
		}
		state, err := supersessionCreation(ctx, tx, atom.ID)
		if err != nil {
			return false, err
		}
		managed = state == "managed"
	}
	if !managed {
		return true, nil
	}
	c, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE old_event=? OR new_event=? OR relation_event=?", event.ID, event.ID, event.ID))
	if err != nil || verifySupersession(ctx, tx, a.snapshot, c) != nil {
		return false, domain.Fail("policy_unavailable", "historical supersession binding is unavailable")
	}
	r := c.Receipt
	valid := event.ID == c.EdgeEvent && atom.ID == r.RelationID && atom.Revision == 1
	if event.ID == c.OldEvent && atom.ID == r.OldID && atom.Revision == r.OldRevision {
		valid = true
	} else if event.ID == c.NewEvent && atom.ID == r.NewID && atom.Revision == r.NewRevision {
		valid = true
	}
	if !valid || correlation != r.CorrelationID || event.OccurredAt.UnixMicro() != c.Recorded {
		return false, domain.Fail("policy_unavailable", "historical supersession binding differs")
	}
	if !supersessionPermission(a.decision, r.OldID, r.NewID, r.RelationID) {
		return false, nil
	}
	if _, _, err := compositionVerifySupersessionMetadata(ctx, tx, compositionSupersessionKey{principal: c.Principal, commandID: r.CommandID}); err != nil {
		return false, err
	}
	if err := a.currentUsing(ctx, tx); err != nil {
		return false, err
	}
	return true, nil
}

func (a *authorizedAccess) supersessionHistory(ctx context.Context, tx *sql.Tx, event *scopepolicy.Historical, atom domain.Atom, correlation string) (bool, error) {
	managed := event.Kind == "superseded" || event.Kind == "updated" && event.ID != correlation
	var references int
	if event.Kind == "updated" {
		if err := tx.QueryRowContext(ctx, `SELECT
            (SELECT count(*) FROM supersession_participant_events WHERE event_id=?) +
            (SELECT count(*) FROM supersession_commands WHERE old_event=? OR new_event=?) +
            (SELECT count(*) FROM events WHERE command_id=? AND kind='superseded')`, event.ID, event.ID, event.ID, correlation).Scan(&references); err != nil {
			return false, err
		}
		managed = managed || references != 0
	}
	if event.Kind == "created" || event.Kind == "adopted" {
		if a.snapshot.Objects[atom.ID].Guard.RelationType != "supersedes" {
			return true, nil
		}
		state, err := supersessionCreation(ctx, tx, atom.ID)
		if err != nil {
			return false, err
		}
		managed = state == "managed"
	}
	if !managed {
		return true, nil
	}
	c, err := readSupersessionMetadata(tx.QueryRowContext(ctx, "SELECT "+supersessionMetadataColumns+" FROM supersession_commands WHERE old_event=? OR new_event=? OR relation_event=?", event.ID, event.ID, event.ID))
	if err != nil || verifySupersession(ctx, tx, a.snapshot, c) != nil {
		return false, domain.Fail("policy_unavailable", "historical supersession binding is unavailable")
	}
	r := c.Receipt
	other := ""
	valid := event.ID == c.EdgeEvent && atom.ID == r.RelationID && atom.Revision == 1
	if event.ID == c.OldEvent && atom.ID == r.OldID && atom.Revision == r.OldRevision {
		valid, other = true, r.NewID
	} else if event.ID == c.NewEvent && atom.ID == r.NewID && atom.Revision == r.NewRevision {
		valid, other = true, r.OldID
	}
	if !valid || correlation != r.CorrelationID || event.OccurredAt.UnixMicro() != c.Recorded {
		return false, domain.Fail("policy_unavailable", "historical supersession binding differs")
	}
	if !supersessionPermission(a.decision, r.OldID, r.NewID, r.RelationID) {
		return false, nil
	}
	expires := a.decision.ExpiresAt
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(expires) {
		expires = callerDeadline
	}
	work, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	checkWork := func() error {
		if err := supersessionContextCurrent(ctx); err != nil {
			return err
		}
		if !time.Now().Before(a.decision.ExpiresAt) {
			return domain.Fail("policy_rejected", "authorization lease expired")
		}
		return supersessionContextCurrent(work)
	}
	if err = checkWork(); err != nil {
		return false, err
	}
	currentErr := a.currentUsing(work, tx)
	if err = checkWork(); err != nil {
		return false, err
	}
	if currentErr != nil {
		return false, currentErr
	}
	full, err := readSupersession(tx.QueryRowContext(work, "SELECT "+supersessionColumns+" FROM supersession_commands WHERE principal=? AND command_id=?", c.Principal, r.CommandID))
	if workErr := checkWork(); workErr != nil {
		return false, workErr
	}
	if err != nil || full.Receipt != r {
		return false, domain.Fail("policy_unavailable", "historical supersession request differs")
	}
	if err = a.currentUsing(work, tx); err != nil {
		if workErr := checkWork(); workErr != nil {
			return false, workErr
		}
		return false, err
	}
	// Only this already-authorized current snapshot is inspected. Other
	// participants may have newer versions with different historical authority.
	status := "active"
	if event.ID == c.OldEvent {
		status = "superseded"
	}
	if atom.Status != status || !atom.UpdatedAt.Equal(event.OccurredAt) {
		return false, domain.Fail("policy_unavailable", "historical supersession snapshot differs")
	}
	if err = checkWork(); err != nil {
		return false, err
	}
	event.CorrelationID, event.RelationID, event.OtherAtomID = r.CorrelationID, r.RelationID, other
	return true, nil
}
