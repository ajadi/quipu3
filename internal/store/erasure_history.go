package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A command request is a shared copy, not ownership of every participant.
// Bindings below contain metadata only; requests and history bodies stay sealed.
type erasureCommandBinding struct {
	Principal, Command, Fingerprint, Policy, Relation, Correlation string
	Left, Right, LeftEvent, RightEvent, RelationEvent              string
	LeftRevision, RightRevision, Recorded, Sequence                int64
	Composition                                                    sql.NullString
	HistoryFormat                                                  sql.NullInt64
}

func erasureCommandMetadata(ctx context.Context, tx *sql.Tx, kind, relation string) (erasureCommandBinding, error) {
	var b erasureCommandBinding
	var query string
	switch kind {
	case "contradiction_command":
		query = `SELECT principal,command_id,fingerprint,policy_version,relation_id,correlation_id,
		 left_id,right_id,left_event,right_event,relation_event,left_revision,right_revision,recorded_at,0,NULL,NULL
		 FROM contradiction_commands WHERE relation_id=?`
	case "supersession_command":
		query = `SELECT principal,command_id,fingerprint,policy_version,relation_id,correlation_id,
		 old_id,new_id,old_event,new_event,relation_event,old_revision,new_revision,recorded_at,change_sequence,
		 composition_binding_id,history_record_version FROM supersession_commands WHERE relation_id=?`
	default:
		return b, erasureNotFound()
	}
	err := tx.QueryRowContext(ctx, query, relation).Scan(&b.Principal, &b.Command, &b.Fingerprint, &b.Policy,
		&b.Relation, &b.Correlation, &b.Left, &b.Right, &b.LeftEvent, &b.RightEvent, &b.RelationEvent,
		&b.LeftRevision, &b.RightRevision, &b.Recorded, &b.Sequence, &b.Composition, &b.HistoryFormat)
	return b, err
}

func (p *erasureSeeds) historicalCommand(ctx context.Context, tx *sql.Tx, kind, relation string) (erasureObjectKey, error) {
	key := erasureObjectKey{kind, relation, 1}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	b, err := erasureCommandMetadata(ctx, tx, kind, relation)
	if err != nil {
		return key, err
	}
	if !scopepolicy.Text(b.Principal) || len(b.Principal) > 256 || !validSHA256(b.Fingerprint) ||
		b.Policy != "scope-policy-v1" || b.Relation != relation || b.LeftRevision < 2 || b.RightRevision < 2 ||
		b.Left == b.Right || b.Relation == b.Left || b.Relation == b.Right || b.Recorded < 1 ||
		b.LeftEvent == b.RightEvent || b.LeftEvent == b.RelationEvent || b.RightEvent == b.RelationEvent ||
		(kind == "contradiction_command" && b.Left >= b.Right) ||
		(kind == "supersession_command" && (b.Sequence < 1 || b.HistoryFormat.Valid && b.HistoryFormat.Int64 != 1)) {
		return key, erasureNotFound()
	}
	for _, id := range []string{b.Command, b.Relation, b.Correlation, b.Left, b.Right, b.LeftEvent, b.RightEvent, b.RelationEvent} {
		if domain.ValidateID(id) != nil {
			return key, erasureNotFound()
		}
	}
	if b.Composition.Valid && domain.ValidateID(b.Composition.String) != nil {
		return key, erasureNotFound()
	}
	leftKind, rightKind := "contradicted", "contradicted"
	if kind == "supersession_command" {
		leftKind, rightKind = "superseded", "updated"
	}
	for _, participant := range []struct {
		id, event, kind string
		revision        int64
	}{{b.Left, b.LeftEvent, leftKind, b.LeftRevision}, {b.Right, b.RightEvent, rightKind, b.RightRevision},
		{b.Relation, b.RelationEvent, "created", 1}} {
		var found int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE id=? AND atom_id=? AND atom_revision=?
		 AND kind=? AND command_id=? AND occurred_at=? AND payload_version=1`, participant.event, participant.id,
			participant.revision, participant.kind, b.Correlation, b.Recorded).Scan(&found); err != nil {
			return key, err
		}
		if found != 1 {
			return key, erasureNotFound()
		}
		if err = p.operationalAuthority(ctx, tx, "atom", participant.id, participant.revision); err != nil {
			return key, err
		}
		if participant.revision > 1 {
			if err = p.operationalAuthority(ctx, tx, "atom", participant.id, participant.revision-1); err != nil {
				return key, err
			}
		}
	}
	var bindings int
	if kind == "contradiction_command" {
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM contradiction_participant_events WHERE principal=? AND command_id=?
		 AND relation_id=? AND (event_id=? AND atom_id=? AND other_atom_id=? OR event_id=? AND atom_id=? AND other_atom_id=?)`,
			b.Principal, b.Command, b.Relation, b.LeftEvent, b.Left, b.Right, b.RightEvent, b.Right, b.Left).Scan(&bindings)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM supersession_participant_events WHERE principal=? AND command_id=?
		 AND relation_id=? AND (role='old' AND event_id=? AND atom_id=? AND other_atom_id=?
		 OR role='new' AND event_id=? AND atom_id=? AND other_atom_id=?)`,
			b.Principal, b.Command, b.Relation, b.LeftEvent, b.Left, b.Right, b.RightEvent, b.Right, b.Left).Scan(&bindings)
	}
	if err != nil {
		return key, err
	}
	if bindings != 2 {
		return key, erasureNotFound()
	}
	if key, err = p.addObject(kind, relation, 1, b); err != nil {
		return key, err
	}
	if kind == "supersession_command" {
		if err = p.historicalSupersession(ctx, tx, key, b); err != nil {
			return key, err
		}
	}
	atoms, err := p.operationalAtom(ctx, tx, b.Relation)
	if err != nil {
		return key, err
	}
	for _, atom := range atoms {
		if err = p.addEdge(key, atom); err != nil {
			return key, err
		}
	}
	return key, nil
}

type erasureHistoryBinding struct {
	OldEvent, NewEvent, RelationEvent, Digest string
	Version, RecordCount                      int64
	References                                []erasureObjectKey
}

func (p *erasureSeeds) historicalSupersession(ctx context.Context, tx *sql.Tx, command erasureObjectKey, b erasureCommandBinding) error {
	var captures, sets int
	if err := tx.QueryRowContext(ctx, `SELECT
	 (SELECT count(*) FROM supersession_history_captures WHERE principal=? AND command_id=?),
	 (SELECT count(*) FROM supersession_history_record_sets WHERE principal=? AND command_id=?)`,
		b.Principal, b.Command, b.Principal, b.Command).Scan(&captures, &sets); err != nil {
		return err
	}
	if captures > 1 || sets > 1 || captures+sets > 1 || (sets == 1) != b.HistoryFormat.Valid ||
		b.Composition.Valid && captures != 1 {
		return erasureNotFound()
	}
	if captures+sets == 0 {
		var refs int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM supersession_history_references WHERE principal=? AND command_id=?`,
			b.Principal, b.Command).Scan(&refs); err != nil {
			return err
		}
		if refs != 0 {
			return erasureNotFound()
		}
		return nil // A legacy command has no invented history capture.
	}
	var h erasureHistoryBinding
	kind := "history_capture"
	query := `SELECT old_event,new_event,relation_event,witness_sha256,capture_version,0
	 FROM supersession_history_captures WHERE principal=? AND command_id=?`
	if sets == 1 {
		kind = "history_record"
		query = `SELECT old_event,new_event,relation_event,witness_sha256,1,record_count
		 FROM supersession_history_record_sets WHERE principal=? AND command_id=?`
	}
	if err := tx.QueryRowContext(ctx, query, b.Principal, b.Command).Scan(&h.OldEvent, &h.NewEvent, &h.RelationEvent,
		&h.Digest, &h.Version, &h.RecordCount); err != nil {
		return err
	}
	if h.Version != 1 || !validSHA256(h.Digest) || h.OldEvent != b.LeftEvent || h.NewEvent != b.RightEvent ||
		h.RelationEvent != b.RelationEvent || sets == 1 && h.RecordCount < 1 {
		return erasureNotFound()
	}
	if sets == 1 {
		var count, first, last int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(record_index),-1),coalesce(max(record_index),-1)
		 FROM supersession_history_records WHERE principal=? AND command_id=?`, b.Principal, b.Command).Scan(&count, &first, &last); err != nil {
			return err
		}
		if count != h.RecordCount || first != 0 || last != count-1 {
			return erasureNotFound()
		}
	}
	refs, err := erasureDependencies(ctx, tx, `SELECT atom_id,revision FROM supersession_history_references
	 WHERE principal=? AND command_id=? ORDER BY atom_id,revision`, b.Principal, b.Command)
	if err != nil {
		return err
	}
	mandatory := map[erasureDependency]bool{{b.Left, b.LeftRevision - 1}: false, {b.Left, b.LeftRevision}: false,
		{b.Right, b.RightRevision - 1}: false, {b.Right, b.RightRevision}: false, {b.Relation, 1}: false}
	for _, ref := range refs {
		if err = p.operationalAuthority(ctx, tx, "atom", ref.id, ref.revision); err != nil {
			return err
		}
		if _, ok := mandatory[ref]; ok {
			mandatory[ref] = true
		}
	}
	for _, found := range mandatory {
		if !found {
			return erasureNotFound()
		}
	}
	for _, ref := range refs {
		h.References = append(h.References, erasureObjectKey{"atom", ref.id, ref.revision})
	}
	key, err := p.addObject(kind, command.ID, 1, h)
	if err != nil {
		return err
	}
	return p.addEdge(command, key)
}

func (p *erasureSeeds) historicalCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if from.Kind != "atom" {
		return nil
	}
	for _, kind := range []string{"contradiction_command", "supersession_command"} {
		query := `SELECT relation_id,1 FROM contradiction_commands WHERE left_id=? OR right_id=? OR relation_id=? ORDER BY relation_id`
		args := []any{from.ID, from.ID, from.ID}
		if kind == "supersession_command" {
			query = `SELECT relation_id,1 FROM supersession_commands WHERE old_id=? OR new_id=? OR relation_id=?
			 UNION SELECT c.relation_id,1 FROM supersession_history_references r JOIN supersession_commands c
			 ON c.principal=r.principal AND c.command_id=r.command_id WHERE r.atom_id=? AND r.revision=? ORDER BY relation_id`
			args = append(args, from.ID, from.Revision)
		}
		commands, err := erasureDependencies(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		for _, c := range commands {
			key, err := p.historicalCommand(ctx, tx, kind, c.id)
			if err != nil {
				return err
			}
			if err = p.addEdge(from, key); err != nil {
				return err
			}
		}
	}
	return nil
}
