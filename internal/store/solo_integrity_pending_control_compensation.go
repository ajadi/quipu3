package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
)

func soloPendingCompensation(ctx context.Context, conn *sql.Conn, row int64) (bool, error) {
	var command, preview, event, target, payload string
	var ordinal, revision int64
	err := conn.QueryRowContext(ctx, `SELECT command_id,effect_ordinal,preview_id,event_id,target_ref_id,resulting_revision,result_payload_id FROM solo_compensation_receipts WHERE rowid=?`, row).Scan(&command, &ordinal, &preview, &event, &target, &revision, &payload)
	if err != nil {
		return false, err
	}
	o, ok, err := soloPendingCommand(ctx, conn, command)
	if err != nil || !ok || o.operation != "withdraw.apply" || ordinal < 1 || revision < 1 {
		return false, err
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_commands WHERE command_id=? AND preview_id=?`, command, preview)
	if err != nil || !ok {
		return false, err
	}
	if ok, err = soloPendingPreview(ctx, conn, 0, preview); err != nil || !ok {
		return false, err
	}
	var pc string
	if err = conn.QueryRowContext(ctx, `SELECT command_id FROM solo_previews WHERE preview_id=?`, preview).Scan(&pc); err != nil {
		return false, err
	}
	po, ok, err := soloPendingCommand(ctx, conn, pc)
	if err != nil || !ok {
		return false, err
	}
	effect, ok, err := soloPendingPreviewEffect(ctx, conn, preview, int(ordinal), po)
	if err != nil || !ok || effect.Disposition != "apply" || effect.TargetRefID != target {
		return false, err
	}
	if effect.Kind == "state" && effect.Target.Kind == "state" {
		return soloPendingStateCompensation(ctx, conn, command, ordinal, preview, event, target, revision, payload)
	}
	// Support receipts use a separate historical equation.
	if effect.Target.Kind != "atom" && effect.Target.Kind != "relation" {
		return false, nil
	}
	if effect.Kind != "field" && effect.Kind != "create" && effect.Kind != "edge" {
		return false, nil
	}
	p, sources, ok, err := soloIntegrityPendingPayload(ctx, conn, payload)
	if err != nil || !ok || p.State != "present" || p.Core != o.core || p.Principal != o.principal || p.Project != o.project {
		return false, err
	}
	want := append(slices.Clone(effect.Sources), soloPayloadSource{TargetRefID: target, Revision: revision, Role: "privacy"})
	slices.SortFunc(want, compareSoloPayloadSource)
	want = slices.Compact(want)
	if !reflect.DeepEqual(want, sources) {
		return false, nil
	}
	if ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_support_barriers WHERE rowid>0 AND command_id=? AND target_ref_id=? AND revision=?`, command, target, effect.TargetRevision); err != nil || !ok {
		return false, err
	}
	var receipt soloCompensationAtomReceipt
	if !soloIntegrityPendingValue(p, &receipt) || receipt.Version != "solo-compensation-atom/v1" || receipt.CommandID != command || receipt.EffectOrdinal != ordinal || receipt.EventID != event || receipt.Target != effect.Target || receipt.Before.ID != effect.Target.ID || receipt.Before.Revision < effect.ExpectedHead || receipt.After.Revision != receipt.Before.Revision+1 || receipt.After.Revision != revision || receipt.After.UpdatedAt.UnixMicro() != p.At {
		return false, nil
	}
	ok, err = soloIntegrityPendingExists(ctx, conn, `SELECT 1 FROM solo_command_steps WHERE rowid>0 AND command_id=? AND state IN('running','barrier_committed') AND policy_epoch=? AND next_effect_ordinal<=? AND ?<next_effect_ordinal+16`, command, p.Epoch, ordinal, ordinal)
	if err != nil || !ok {
		return false, err
	}
	current, ok, err := soloPendingCompensationEvent(ctx, conn, effect.Target.ID, revision)
	if err != nil || !ok || current.id != event || current.command != command || current.kind != "updated" || !soloCompensationSameAtom(current.atom, receipt.After) {
		return false, err
	}
	previous, ok, err := soloPendingCompensationEvent(ctx, conn, effect.Target.ID, revision-1)
	if err != nil || !ok || !soloCompensationSameAtom(previous.atom, receipt.Before) {
		return false, err
	}
	expected := receipt.Before
	if effect.Kind == "field" {
		var inverse soloFieldInverse
		if soloCompensationDecode(effect.Inverse, &inverse) != nil || inverse.Version != "solo-field-inverse/v1" || !slices.Equal(inverse.Fields, receipt.Fields) || len(inverse.Before) != len(inverse.Fields) || len(inverse.After) != len(inverse.Fields) || len(inverse.Fields) == 0 || len(inverse.Fields) > 7 {
			return false, nil
		}
		seen := map[string]bool{}
		for _, field := range inverse.Fields {
			if seen[field] {
				return false, nil
			}
			seen[field] = true
			before, e := soloCompensationField(receipt.Before, field)
			if e != nil || !soloCompensationJSONEqual(before, inverse.After[field]) || !soloPendingSetAtomField(&expected, field, inverse.Before[field]) {
				return false, nil
			}
		}
	} else {
		if !reflect.DeepEqual(receipt.Fields, []string{"atom.status"}) {
			return false, nil
		}
		expected.Status = "invalidated"
	}
	if slices.Contains(receipt.Fields, "atom.value") {
		expected.Value.Revision = receipt.Before.Value.Revision + 1
		if expected.Value.Validate() != nil {
			return false, nil
		}
	}
	expected.Revision = receipt.After.Revision
	expected.UpdatedAt = receipt.After.UpdatedAt
	return soloCompensationSameAtom(expected, receipt.After), nil
}

func soloPendingSetAtomField(a *domain.Atom, field string, raw json.RawMessage) bool {
	var value any
	switch field {
	case "atom.confidence":
		value = &a.Confidence
	case "atom.importance":
		value = &a.Importance
	case "atom.valid_from":
		value = &a.ValidFrom
	case "atom.valid_until":
		value = &a.ValidUntil
	case "atom.status":
		value = &a.Status
	case "atom.value":
		value = &a.Value
	default:
		return false
	}
	return json.Unmarshal(raw, value) == nil
}

func soloPendingCompensationEvent(ctx context.Context, conn *sql.Conn, id string, rev int64) (h soloCompensationHistory, ok bool, err error) {
	var row int64
	err = conn.QueryRowContext(ctx, `SELECT rowid FROM events WHERE atom_id=? AND atom_revision=?`, id, rev).Scan(&row)
	if err != nil {
		return h, false, err
	}
	if err = conn.QueryRowContext(ctx, `SELECT rowid>0 AND length(payload)<=65536 AND length(atom_id)<=36 AND length(id)<=36 AND length(scope_key)<=512 FROM events WHERE rowid=?`, row).Scan(&ok); err != nil || !ok {
		return h, false, err
	}
	var raw []byte
	var version int
	var scope string
	err = conn.QueryRowContext(ctx, `SELECT e.id,e.command_id,e.kind,e.occurred_at,e.payload_version,e.scope_key,CASE WHEN NOT EXISTS(SELECT 1 FROM erasure_objects o WHERE (o.object_kind='atom_event' AND o.object_id=e.id) OR (o.object_kind='atom' AND o.object_id=e.atom_id)) THEN e.payload END FROM events e WHERE rowid=?`, row).Scan(&h.id, &h.command, &h.kind, &h.at, &version, &scope, &raw)
	if err != nil {
		return h, false, err
	}
	ok = version == 1 && len(raw) > 0 && soloCompensationDecode(raw, &h.atom) == nil && h.atom.ID == id && h.atom.Revision == rev && h.atom.Scope.Key() == scope && h.atom.UpdatedAt.UnixMicro() == h.at
	return h, ok, nil
}
