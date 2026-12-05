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

var errErasureBasisHistory = errors.New("invalid native erasure history basis")

// This is native metadata capture, not replay of the original WritePolicy or
// reconstruction of a redacted witness. Each normalized record is a separate
// fact; record_count has no invented lifetime cap.
type erasureBasisHistoryMetadata struct {
	Principal      string  `json:"principal"`
	Command        string  `json:"command_id"`
	Fingerprint    string  `json:"fingerprint,omitempty"`
	Policy         string  `json:"policy_version,omitempty"`
	Relation       string  `json:"relation_id,omitempty"`
	Correlation    string  `json:"correlation_id,omitempty"`
	First          string  `json:"first_id,omitempty"`
	Second         string  `json:"second_id,omitempty"`
	FirstRevision  int64   `json:"first_revision,omitempty"`
	SecondRevision int64   `json:"second_revision,omitempty"`
	FirstEvent     string  `json:"first_event,omitempty"`
	SecondEvent    string  `json:"second_event,omitempty"`
	RelationEvent  string  `json:"relation_event,omitempty"`
	Recorded       int64   `json:"recorded_at,omitempty"`
	Sequence       int64   `json:"change_sequence,omitempty"`
	Composition    *string `json:"composition_binding_id,omitempty"`
	RecordVersion  *int64  `json:"history_record_version,omitempty"`
	WitnessHash    string  `json:"witness_sha256,omitempty"`
	Count          int64   `json:"record_count,omitempty"`
	Index          *int64  `json:"record_index,omitempty"`
	Role           string  `json:"role,omitempty"`
	Stage          string  `json:"stage,omitempty"`
	Object         string  `json:"object_id,omitempty"`
	Field          string  `json:"field,omitempty"`
	Ordinal        *int64  `json:"ordinal,omitempty"`
	Revision       int64   `json:"revision,omitempty"`
	Event          string  `json:"event_id,omitempty"`
	PayloadState   string  `json:"payload_state,omitempty"`
	PayloadHash    string  `json:"payload_sha256,omitempty"`
	Receipt        string  `json:"redaction_receipt_id,omitempty"`
	Bytes          *int64  `json:"removed_payload_bytes,omitempty"`
	Redacted       *int64  `json:"redacted_at,omitempty"`
}

func captureErasureBasisHistoryUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || !slices.Contains([]string{"contradiction_commands", "contradiction_participant_events", "supersession_commands", "supersession_history_captures", "supersession_history_record_sets", "supersession_history_records", "supersession_history_references", "supersession_participant_events"}, family) {
		return zero, errErasureBasisHistory
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	var m erasureBasisHistoryMetadata
	if family == "contradiction_participant_events" || family == "supersession_participant_events" {
		m, f.Relations, err = erasureBasisHistoryParticipant(ctx, tx, family, p[0].(string))
	} else {
		principal, command := p[0].(string), p[1].(string)
		if domain.ValidateID(command) != nil {
			return zero, errErasureBasisHistory
		}
		if family == "contradiction_commands" || family == "supersession_commands" {
			m, f.Relations, err = erasureBasisHistoryCommand(ctx, tx, family, principal, command)
		} else {
			m, f.Relations, err = erasureBasisHistoryChild(ctx, tx, family, principal, command, p)
		}
	}
	if err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	// All eight declared native PKs are unversioned. Business revisions are
	// metadata (and, for references, part of the composite PK).
	return f, nil
}

func erasureBasisHistoryHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func erasureBasisHistoryEvent(ctx context.Context, tx erasureBasisReader, id, atom string, rev int64, kind, correlation string, at int64) (erasureBasisSourceRelation, error) {
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE id=? AND atom_id=? AND atom_revision=? AND kind=? AND command_id=? AND occurred_at=? AND payload_version=1)`, id, atom, rev, kind, correlation, at).Scan(&valid)
	if err != nil {
		return erasureBasisSourceRelation{}, err
	}
	if !valid {
		return erasureBasisSourceRelation{}, errErasureBasisHistory
	}
	return erasureBasisRelation(ctx, "event", "events", rev, id)
}

func erasureBasisHistoryCommand(ctx context.Context, tx erasureBasisReader, table, principal, command string) (erasureBasisHistoryMetadata, []erasureBasisSourceRelation, error) {
	var m erasureBasisHistoryMetadata
	var relations []erasureBasisSourceRelation
	first, second, kind1, kind2, copyKind := "left", "right", "contradicted", "contradicted", "contradiction_command"
	extra := "0,NULL,NULL"
	if table == "supersession_commands" {
		first, second, kind1, kind2, copyKind = "old", "new", "superseded", "updated", "supersession_command"
		extra = "change_sequence,composition_binding_id,history_record_version"
	}
	if table == "supersession_commands" {
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(principal AS BLOB))+length(CAST(fingerprint AS BLOB))+length(CAST(policy_version AS BLOB))+length(CAST(relation_id AS BLOB))+length(CAST(correlation_id AS BLOB))+length(CAST(old_id AS BLOB))+length(CAST(new_id AS BLOB))+length(CAST(old_event AS BLOB))+length(CAST(new_event AS BLOB))+length(CAST(relation_event AS BLOB))+coalesce(length(CAST(composition_binding_id AS BLOB)),0)),0) FROM supersession_commands WHERE principal=? AND command_id=?`, 4096, principal, command); err != nil {
			return m, nil, err
		}
	}
	// Separate closed query avoids referring to a nonexistent composition column.
	if table == "contradiction_commands" {
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(principal AS BLOB))+length(CAST(fingerprint AS BLOB))+length(CAST(policy_version AS BLOB))+length(CAST(relation_id AS BLOB))+length(CAST(correlation_id AS BLOB))+length(CAST(left_id AS BLOB))+length(CAST(right_id AS BLOB))+length(CAST(left_event AS BLOB))+length(CAST(right_event AS BLOB))+length(CAST(relation_event AS BLOB))),0) FROM contradiction_commands WHERE principal=? AND command_id=?`, 4096, principal, command); err != nil {
			return m, nil, err
		}
	}
	err := tx.QueryRowContext(ctx, `SELECT principal,command_id,fingerprint,policy_version,relation_id,correlation_id,`+first+`_id,`+second+`_id,`+first+`_revision,`+second+`_revision,`+first+`_event,`+second+`_event,relation_event,recorded_at,`+extra+` FROM `+table+` WHERE principal=? AND command_id=?`, principal, command).Scan(&m.Principal, &m.Command, &m.Fingerprint, &m.Policy, &m.Relation, &m.Correlation, &m.First, &m.Second, &m.FirstRevision, &m.SecondRevision, &m.FirstEvent, &m.SecondEvent, &m.RelationEvent, &m.Recorded, &m.Sequence, &m.Composition, &m.RecordVersion)
	if err != nil {
		return m, nil, err
	}
	if !scopepolicy.Text(m.Principal) || len(m.Principal) > 256 || m.Recorded < 1 || !erasureBasisHistoryHash(m.Fingerprint) || m.Policy != "scope-policy-v1" || m.FirstRevision <= 1 || m.SecondRevision <= 1 || m.First == m.Second || m.Relation == m.First || m.Relation == m.Second || table == "contradiction_commands" && m.First >= m.Second || table == "supersession_commands" && m.Sequence < 1 || m.RecordVersion != nil && *m.RecordVersion != 1 {
		return m, nil, errErasureBasisHistory
	}
	for _, id := range []string{m.Relation, m.Correlation, m.First, m.Second, m.FirstEvent, m.SecondEvent, m.RelationEvent} {
		if domain.ValidateID(id) != nil {
			return m, nil, errErasureBasisHistory
		}
	}
	if m.FirstEvent == m.SecondEvent || m.FirstEvent == m.RelationEvent || m.SecondEvent == m.RelationEvent {
		return m, nil, errErasureBasisHistory
	}
	if m.Composition != nil && domain.ValidateID(*m.Composition) != nil {
		return m, nil, errErasureBasisHistory
	}
	for _, e := range []struct {
		id, atom, kind string
		rev            int64
	}{{m.FirstEvent, m.First, kind1, m.FirstRevision}, {m.SecondEvent, m.Second, kind2, m.SecondRevision}, {m.RelationEvent, m.Relation, "created", 1}} {
		r, err := erasureBasisHistoryEvent(ctx, tx, e.id, e.atom, e.rev, e.kind, m.Correlation, m.Recorded)
		if err != nil {
			return m, nil, err
		}
		relations = append(relations, r)
	}
	if m.Composition != nil {
		var bound bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_temporal_compositions WHERE binding_id=? AND version=1 AND principal=? AND operation_id=? AND supersession_fingerprint=? AND recorded_at=?)`, *m.Composition, m.Principal, m.Command, m.Fingerprint, m.Recorded).Scan(&bound); err != nil {
			return m, nil, err
		}
		if !bound {
			return m, nil, errErasureBasisHistory
		}
		r, err := erasureBasisRelation(ctx, "composition", "supersession_temporal_compositions", 1, *m.Composition)
		if err != nil {
			return m, nil, err
		}
		relations = append(relations, r)
	}
	body, rs, err := erasureBasisHistoryPayload(ctx, tx, table, "request", principal, command, -1, copyKind, m.Relation, &m)
	if err != nil {
		return m, nil, err
	}
	relations = append(relations, rs...)
	if m.PayloadState == "original" {
		if table == "contradiction_commands" {
			_, err = readContradiction(tx.QueryRowContext(ctx, `SELECT `+contradictionColumns+` FROM contradiction_commands WHERE principal=? AND command_id=?`, principal, command))
		} else {
			_, err = readSupersessionPrepared(tx.QueryRowContext(ctx, `SELECT `+supersessionColumns+` FROM supersession_commands WHERE principal=? AND command_id=?`, principal, command), nil)
		}
		if err != nil || knowledgeHash(body) != m.Fingerprint {
			return m, nil, errErasureBasisHistory
		}
	}
	return m, relations, nil
}

func erasureBasisHistoryParticipant(ctx context.Context, tx erasureBasisReader, table, id string) (erasureBasisHistoryMetadata, []erasureBasisSourceRelation, error) {
	var m erasureBasisHistoryMetadata
	if domain.ValidateID(id) != nil {
		return m, nil, errErasureBasisHistory
	}
	parent, role := "contradiction_commands", "''"
	if table == "supersession_participant_events" {
		parent, role = "supersession_commands", "role"
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(principal AS BLOB))+length(CAST(command_id AS BLOB))+length(CAST(atom_id AS BLOB))+length(CAST(other_atom_id AS BLOB))+length(CAST(relation_id AS BLOB))+length(CAST(`+role+` AS BLOB))),0) FROM `+table+` WHERE event_id=?`, 4096, id); err != nil {
		return m, nil, err
	}
	err := tx.QueryRowContext(ctx, `SELECT principal,command_id,atom_id,other_atom_id,relation_id,`+role+` FROM `+table+` WHERE event_id=?`, id).Scan(&m.Principal, &m.Command, &m.First, &m.Second, &m.Relation, &m.Role)
	if err != nil {
		return m, nil, err
	}
	p, _, err := erasureBasisHistoryCommand(ctx, tx, parent, m.Principal, m.Command)
	if err != nil {
		return m, nil, err
	}
	valid := m.Relation == p.Relation && (id == p.FirstEvent && m.First == p.First && m.Second == p.Second && (parent == "contradiction_commands" || m.Role == "old") || id == p.SecondEvent && m.First == p.Second && m.Second == p.First && (parent == "contradiction_commands" || m.Role == "new"))
	if !valid {
		return m, nil, errErasureBasisHistory
	}
	m.Event = id
	m.Revision = p.FirstRevision
	if id == p.SecondEvent {
		m.Revision = p.SecondRevision
	}
	r, err := erasureBasisRelation(ctx, "command", parent, 0, m.Principal, m.Command)
	if err != nil {
		return m, nil, err
	}
	e, err := erasureBasisRelation(ctx, "event", "events", m.Revision, id)
	return m, []erasureBasisSourceRelation{r, e}, err
}

// Payload reads are capped before Go allocation. A retained first seal proves
// the native redaction, not the original payload hash after its removal.
func erasureBasisHistoryPayload(ctx context.Context, tx erasureBasisReader, table, column, principal, command string, index int64, kind, id string, m *erasureBasisHistoryMetadata) ([]byte, []erasureBasisSourceRelation, error) {
	where, args := "principal=? AND command_id=?", []any{principal, command}
	copyRevision := int64(1)
	if index >= 0 {
		where += " AND record_index=?"
		args = append(args, index)
		if index == int64(^uint64(0)>>1) {
			return nil, nil, errErasureBasisHistory
		}
		copyRevision = index + 1
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(`+column+` AS BLOB))),0) FROM `+table+` WHERE `+where, 65536, args...); err != nil {
		return nil, nil, err
	}
	var sealCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, kind, id, copyRevision).Scan(&sealCount); err != nil {
		return nil, nil, err
	}
	if sealCount == 0 {
		var raw []byte
		var valid bool
		err := tx.QueryRowContext(ctx, `SELECT CAST(`+column+` AS BLOB),json_valid(`+column+`) AND json_type(`+column+`)='object' AND json_extract(`+column+`,'$.type') IS NOT 'quipu.erasure-redaction/1' FROM `+table+` WHERE `+where, args...).Scan(&raw, &valid)
		if err != nil {
			return nil, nil, err
		}
		if !valid {
			return nil, nil, errErasureBasisHistory
		}
		if column == "record" {
			var r supersessionCaptureRecord
			if json.Unmarshal(raw, &r) != nil {
				return nil, nil, errErasureBasisHistory
			}
			var marker struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(r.Value, &marker) == nil && marker.Type == "quipu.erasure-redaction/1" {
				return nil, nil, errErasureBasisHistory
			}
			var text string
			if json.Unmarshal(r.Value, &text) == nil && json.Unmarshal([]byte(text), &marker) == nil && marker.Type == "quipu.erasure-redaction/1" {
				return nil, nil, errErasureBasisHistory
			}
		}
		m.PayloadState, m.PayloadHash = "original", knowledgeHash(raw)
		return raw, nil, nil
	}
	if sealCount != 1 {
		return nil, nil, errErasureBasisHistory
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(receipt_id AS BLOB))),0) FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, 36, kind, id, copyRevision); err != nil {
		return nil, nil, err
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_history_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_history_copies c ON c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND m.object_kind=m.copy_kind AND m.object_id=m.copy_id AND m.object_revision=1 AND c.principal=? AND c.command_id=? AND m.payload_bytes BETWEEN 0 AND 65536 AND m.redacted_at>0 AND m.redacted_at>=r.recorded_at AND EXISTS(SELECT 1 FROM erasure_gc g WHERE g.receipt_id=m.receipt_id) AND m.marker IS json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id))`, kind, id, copyRevision, principal, command).Scan(&valid)
	if err != nil {
		return nil, nil, err
	}
	if !valid {
		return nil, nil, errErasureBasisHistory
	}
	if column == "record" {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_records n JOIN erasure_history_record_redaction_updates u USING(principal,command_id,record_index) WHERE n.principal=? AND n.command_id=? AND n.record_index=? AND n.record IS u.record_marker)`, principal, command, index).Scan(&valid)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` n JOIN erasure_history_redactions m ON m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? WHERE n.principal=? AND n.command_id=? AND n.`+column+` IS m.marker)`, kind, id, copyRevision, principal, command).Scan(&valid)
	}
	if err != nil {
		return nil, nil, err
	}
	if !valid {
		return nil, nil, errErasureBasisHistory
	}
	var size, at int64
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_history_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, kind, id, copyRevision).Scan(&m.Receipt, &size, &at)
	if err != nil {
		return nil, nil, err
	}
	if domain.ValidateID(m.Receipt) != nil {
		return nil, nil, errErasureBasisHistory
	}
	m.PayloadState, m.Bytes, m.Redacted = "redacted", &size, &at
	r, err := erasureBasisRelation(ctx, "redaction", "erasure_history_redactions", 0, kind, id, copyRevision)
	return nil, []erasureBasisSourceRelation{r}, err
}

func erasureBasisHistoryChild(ctx context.Context, tx erasureBasisReader, family, principal, command string, parts []any) (erasureBasisHistoryMetadata, []erasureBasisSourceRelation, error) {
	m, _, err := erasureBasisHistoryCommand(ctx, tx, "supersession_commands", principal, command)
	if err != nil {
		return m, nil, err
	}
	parent, err := erasureBasisRelation(ctx, "command", "supersession_commands", 0, principal, command)
	if err != nil {
		return m, nil, err
	}
	relations := []erasureBasisSourceRelation{parent}
	// A child carries its own payload state, not its parent's request state.
	m.PayloadState, m.PayloadHash, m.Receipt, m.Bytes, m.Redacted = "", "", "", nil, nil
	switch family {
	case "supersession_history_captures", "supersession_history_record_sets":
		countColumn := "capture_version"
		if family == "supersession_history_record_sets" {
			countColumn = "record_count"
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(witness_sha256 AS BLOB))+length(CAST(old_event AS BLOB))+length(CAST(new_event AS BLOB))+length(CAST(relation_event AS BLOB))),0) FROM `+family+` WHERE principal=? AND command_id=?`, 172, principal, command); err != nil {
			return m, nil, err
		}
		var a, b, c string
		var n int64
		err = tx.QueryRowContext(ctx, `SELECT old_event,new_event,relation_event,`+countColumn+`,witness_sha256 FROM `+family+` WHERE principal=? AND command_id=?`, principal, command).Scan(&a, &b, &c, &n, &m.WitnessHash)
		if err != nil {
			return m, nil, err
		}
		if a != m.FirstEvent || b != m.SecondEvent || c != m.RelationEvent || !erasureBasisHistoryHash(m.WitnessHash) {
			return m, nil, errErasureBasisHistory
		}
		if family == "supersession_history_captures" {
			if n != 1 {
				return m, nil, errErasureBasisHistory
			}
			raw, rs, err := erasureBasisHistoryPayload(ctx, tx, family, "witness", principal, command, -1, "history_capture", m.Relation, &m)
			if err != nil {
				return m, nil, err
			}
			relations = append(relations, rs...)
			if m.PayloadState == "original" {
				var w supersessionCapture
				if json.Unmarshal(raw, &w) != nil || knowledgeHash(raw) != m.WitnessHash || !erasureBasisHistoryWitness(m, w) || len(w.BeforeClosure) < 2 || len(w.BeforeClosure) > 256 || len(w.ResultClosure) < 3 || len(w.ResultClosure) > 256 {
					return m, nil, errErasureBasisHistory
				}
				for _, closure := range [][]supersessionDisclosureCapture{w.BeforeClosure, w.ResultClosure} {
					for _, o := range closure {
						r, err := erasureBasisHistoryReferenceRelation(ctx, tx, principal, command, o.ID, o.Revision)
						if err != nil {
							return m, nil, err
						}
						if !slices.Contains(relations, r) {
							relations = append(relations, r)
						}
					}
				}
			}
		} else {
			if n <= 0 || m.RecordVersion == nil || *m.RecordVersion != 1 || m.Composition != nil {
				return m, nil, errErasureBasisHistory
			}
			var count, lo, hi int64
			err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(record_index),-1),coalesce(max(record_index),-1) FROM supersession_history_records WHERE principal=? AND command_id=?`, principal, command).Scan(&count, &lo, &hi)
			if err != nil {
				return m, nil, err
			}
			if count != n || lo != 0 || hi != n-1 {
				return m, nil, errErasureBasisHistory
			}
			m.Count = n
			var conflict bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_captures WHERE principal=? AND command_id=?)`, principal, command).Scan(&conflict); err != nil {
				return m, nil, err
			}
			if conflict {
				return m, nil, errErasureBasisHistory
			}
		}
	case "supersession_history_records":
		index := parts[2].(int64)
		if index < 0 {
			return m, nil, errErasureBasisHistory
		}
		var count int64
		var a, b, c, digest string
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(witness_sha256 AS BLOB))+length(CAST(old_event AS BLOB))+length(CAST(new_event AS BLOB))+length(CAST(relation_event AS BLOB))),0) FROM supersession_history_record_sets WHERE principal=? AND command_id=?`, 172, principal, command); err != nil {
			return m, nil, err
		}
		err = tx.QueryRowContext(ctx, `SELECT record_count,old_event,new_event,relation_event,witness_sha256 FROM supersession_history_record_sets WHERE principal=? AND command_id=?`, principal, command).Scan(&count, &a, &b, &c, &digest)
		if err != nil {
			return m, nil, err
		}
		if index >= count || a != m.FirstEvent || b != m.SecondEvent || c != m.RelationEvent || !erasureBasisHistoryHash(digest) || m.RecordVersion == nil || *m.RecordVersion != 1 || m.Composition != nil {
			return m, nil, errErasureBasisHistory
		}
		m.Index = &index
		raw, rs, err := erasureBasisHistoryPayload(ctx, tx, family, "record", principal, command, index, "history_record", m.Relation, &m)
		if err != nil {
			return m, nil, err
		}
		relations = append(relations, rs...)
		if m.PayloadState == "redacted" {
			if err := tx.QueryRowContext(ctx, `SELECT CAST(record AS BLOB) FROM supersession_history_records WHERE principal=? AND command_id=? AND record_index=?`, principal, command, index).Scan(&raw); err != nil {
				return m, nil, err
			}
		}
		var record supersessionCaptureRecord
		if json.Unmarshal(raw, &record) != nil || record.Version != 1 || record.Principal != principal || record.CommandID != command || int64(record.Index) != index || record.Ordinal < 0 {
			return m, nil, errErasureBasisHistory
		}
		if index == 0 {
			if record.Stage != "command" || record.ObjectID != "" || record.Field != "header" || record.Ordinal != 0 {
				return m, nil, errErasureBasisHistory
			}
		} else {
			if !slices.Contains([]string{"before", "result"}, record.Stage) || domain.ValidateID(record.ObjectID) != nil || !slices.Contains([]string{"object", "membership", "source", "restriction", "endpoint"}, record.Field) {
				return m, nil, errErasureBasisHistory
			}
		}
		m.Stage, m.Object, m.Field = record.Stage, record.ObjectID, record.Field
		ordinal := int64(record.Ordinal)
		m.Ordinal = &ordinal
		r, err := erasureBasisRelation(ctx, "record_set", "supersession_history_record_sets", 0, principal, command)
		if err != nil {
			return m, nil, err
		}
		relations = append(relations, r)
		if m.PayloadState == "original" && record.Field == "object" {
			var object supersessionRecordObject
			if json.Unmarshal(record.Value, &object) != nil || object.Object.ID != record.ObjectID || object.Object.Revision < 1 {
				return m, nil, errErasureBasisHistory
			}
			r, err := erasureBasisHistoryReferenceRelation(ctx, tx, principal, command, record.ObjectID, object.Object.Revision)
			if err != nil {
				return m, nil, err
			}
			relations = append(relations, r)
		}
		if m.PayloadState == "original" {
			var valueType string
			if err := tx.QueryRowContext(ctx, `SELECT json_type(record,'$.value') FROM supersession_history_records WHERE principal=? AND command_id=? AND record_index=?`, principal, command, index).Scan(&valueType); err != nil {
				return m, nil, err
			}
			if (record.Field == "restriction" || record.Field == "endpoint") && valueType != "text" || (record.Field == "header" || record.Field == "object" || record.Field == "membership" || record.Field == "source") && valueType != "object" {
				return m, nil, errErasureBasisHistory
			}
			if index == 0 {
				var h supersessionRecordHeader
				if json.Unmarshal(record.Value, &h) != nil || !erasureBasisHistoryWitness(m, h.Witness) || len(h.Witness.BeforeClosure) != 0 || len(h.Witness.ResultClosure) != 0 || h.Witness.RequestFingerprint != m.Fingerprint || h.Before.Objects < 2 || h.Result.Objects < 3 {
					return m, nil, errErasureBasisHistory
				}
			}
		}
	case "supersession_history_references":
		id, revision := parts[2].(string), parts[3].(int64)
		if domain.ValidateID(id) != nil || revision < 1 {
			return m, nil, errErasureBasisHistory
		}
		var present bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_references WHERE principal=? AND command_id=? AND atom_id=? AND revision=?)`, principal, command, id, revision).Scan(&present)
		if err != nil {
			return m, nil, err
		}
		if !present {
			return m, nil, errErasureBasisHistory
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(id AS BLOB))),0) FROM events WHERE atom_id=? AND atom_revision=? AND payload_version=1`, 36, id, revision); err != nil {
			return m, nil, err
		}
		var event string
		err = tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=? AND payload_version=1`, id, revision).Scan(&event)
		if err != nil {
			return m, nil, err
		}
		if domain.ValidateID(event) != nil {
			return m, nil, errErasureBasisHistory
		}
		m.Object, m.Revision, m.Event = id, revision, event
		r, err := erasureBasisRelation(ctx, "event", "events", revision, event)
		if err != nil {
			return m, nil, err
		}
		relations = append(relations, r)
		// Original membership is checked against the actual immutable producer
		// view. After GC the retained native reference is not a reconstructed
		// closure; bind a verified sealed witness/shell instead.
		var original bool
		// The native reference view expands JSON. Admit native payload lengths
		// before invoking it; records remain individually bounded, not capped in count.
		var largest int64
		err = tx.QueryRowContext(ctx, `SELECT max(size) FROM (SELECT coalesce(max(length(CAST(witness AS BLOB))),0) AS size FROM supersession_history_captures WHERE principal=? AND command_id=? UNION ALL SELECT coalesce(max(length(CAST(record AS BLOB))),0) FROM supersession_history_records WHERE principal=? AND command_id=?)`, principal, command, principal, command).Scan(&largest)
		if err != nil {
			return m, nil, err
		}
		if largest > 65536 {
			return m, nil, errErasureBasisHistory
		}
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_reference_values WHERE principal=? AND command_id=? AND atom_id=? AND revision=?)`, principal, command, id, revision).Scan(&original)
		if err != nil {
			return m, nil, err
		}
		if original {
			m.PayloadState = "original_reference"
		} else {
			var capture bool
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_captures WHERE principal=? AND command_id=?)`, principal, command).Scan(&capture)
			if err != nil {
				return m, nil, err
			}
			if capture {
				var cm erasureBasisHistoryMetadata
				_, rs, err := erasureBasisHistoryPayload(ctx, tx, "supersession_history_captures", "witness", principal, command, -1, "history_capture", m.Relation, &cm)
				if err != nil {
					return m, nil, err
				}
				if cm.PayloadState != "redacted" {
					return m, nil, errErasureBasisHistory
				}
				relations = append(relations, rs...)
			} else {
				var index int64
				err = tx.QueryRowContext(ctx, `SELECT n.record_index FROM supersession_history_records n JOIN erasure_history_redactions m ON m.copy_kind='history_record' AND m.copy_id=? AND m.copy_revision=n.record_index+1 WHERE n.principal=? AND n.command_id=? AND json_extract(n.record,'$.field')='object' AND json_extract(n.record,'$.object_id')=? AND json_extract(n.record,'$.stage') IN ('before','result') ORDER BY n.record_index LIMIT 1`, m.Relation, principal, command, id).Scan(&index)
				if err != nil {
					return m, nil, err
				}
				var cm erasureBasisHistoryMetadata
				_, rs, err := erasureBasisHistoryPayload(ctx, tx, "supersession_history_records", "record", principal, command, index, "history_record", m.Relation, &cm)
				if err != nil {
					return m, nil, err
				}
				if cm.PayloadState != "redacted" {
					return m, nil, errErasureBasisHistory
				}
				relations = append(relations, rs...)
			}
			m.PayloadState = "retained_redacted_reference"
		}
	}
	return m, relations, nil
}

func erasureBasisHistoryWitness(m erasureBasisHistoryMetadata, w supersessionCapture) bool {
	return w.Version == 1 && w.Principal == m.Principal && w.Sequence == m.Sequence && w.Receipt.Version == 1 && !w.Receipt.Duplicate && w.Receipt.CommandID == m.Command && w.Receipt.RelationID == m.Relation && w.Receipt.CorrelationID == m.Correlation && w.Receipt.OldID == m.First && w.Receipt.NewID == m.Second && w.Receipt.OldRevision == m.FirstRevision && w.Receipt.NewRevision == m.SecondRevision && w.Old.Role == "old" && w.New.Role == "new" && w.Old.AtomID == m.First && w.New.AtomID == m.Second && w.Old.EventID == m.FirstEvent && w.New.EventID == m.SecondEvent && w.EdgeEvent == m.RelationEvent && w.Old.Before.Revision == m.FirstRevision-1 && w.New.Before.Revision == m.SecondRevision-1 && w.Old.Before.Status == "active" && w.New.Before.Status == "active" && erasureBasisHistoryHash(w.Old.ResultSHA256) && erasureBasisHistoryHash(w.New.ResultSHA256) && erasureBasisHistoryHash(w.Old.ProjectionSHA256) && erasureBasisHistoryHash(w.New.ProjectionSHA256) && erasureBasisHistoryHash(w.Old.BeforeSHA256) && erasureBasisHistoryHash(w.New.BeforeSHA256) && erasureBasisHistoryHash(w.EdgeSHA256)
}

func erasureBasisHistoryReferenceRelation(ctx context.Context, tx erasureBasisReader, principal, command, id string, revision int64) (erasureBasisSourceRelation, error) {
	if domain.ValidateID(id) != nil || revision < 1 {
		return erasureBasisSourceRelation{}, errErasureBasisHistory
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM supersession_history_references h JOIN events e ON e.atom_id=h.atom_id AND e.atom_revision=h.revision AND e.payload_version=1 WHERE h.principal=? AND h.command_id=? AND h.atom_id=? AND h.revision=?)`, principal, command, id, revision).Scan(&valid)
	if err != nil {
		return erasureBasisSourceRelation{}, err
	}
	if !valid {
		return erasureBasisSourceRelation{}, errErasureBasisHistory
	}
	return erasureBasisRelation(ctx, "reference", "supersession_history_references", 0, principal, command, id, revision)
}

func captureErasureBasisHistory(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisHistoryUsing(ctx, reader, family, nativeKey)
}
