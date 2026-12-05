package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The caller owns the transaction and authenticates its retained postcondition
// heads. These inputs are additionally matched to the immutable accepted effect.
type soloCompensationApplyRequest struct {
	CommandID, EffectID string
	EffectOrdinal       int64
	Effect              soloWithdrawalEffect
	Heads               []soloWithdrawalHead
	Admission           scopepolicy.Admission
}

type soloCompensationApplyResult struct {
	Target                   domain.SoloTarget
	Before, After            int64
	EventID, ResultPayloadID string
	EpochDelta               int64
	Heads                    []soloWithdrawalHead
}

type soloCompensationAtomReceipt struct {
	Version       string            `json:"version"`
	CommandID     string            `json:"command_id"`
	EffectOrdinal int64             `json:"effect_ordinal"`
	EventID       string            `json:"event_id"`
	Target        domain.SoloTarget `json:"target"`
	Fields        []string          `json:"fields"`
	Before        domain.Atom       `json:"before"`
	After         domain.Atom       `json:"after"`
}

type soloFieldInverse struct {
	Version string                     `json:"version"`
	Fields  []string                   `json:"fields"`
	Before  map[string]json.RawMessage `json:"before"`
	After   map[string]json.RawMessage `json:"after"`
}

func soloCompensationHead(heads []soloWithdrawalHead, ref string, target domain.SoloTarget) (int64, error) {
	var revision int64
	for _, h := range heads {
		if h.TargetRefID == ref {
			if revision != 0 || h.Target != target || h.Revision < 1 {
				return 0, soloCompensationRecovery()
			}
			revision = h.Revision
		}
	}
	if revision == 0 {
		return 0, soloCompensationRecovery()
	}
	return revision, nil
}

// Never accepts a caller-invented effect or a different command's barrier.
func (s *Store) soloCompensationAccepted(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, r soloCompensationApplyRequest) (soloWithdrawalCommandStep, string, error) {
	var digest, preview, payload, payloadDigest string
	var epoch int64
	if err := tx.QueryRowContext(ctx, `SELECT c.request_digest,c.preview_id,e.payload_id,e.payload_digest,p.policy_epoch FROM solo_commands c JOIN solo_preview_effects e ON e.preview_id=c.preview_id JOIN solo_payloads p ON p.payload_id=e.payload_id WHERE c.command_id=? AND e.ordinal=? AND e.disposition='apply'`, r.CommandID, r.EffectOrdinal).Scan(&digest, &preview, &payload, &payloadDigest, &epoch); err != nil {
		return soloWithdrawalCommandStep{}, "", soloCompensationRecovery()
	}
	step, err := s.soloWithdrawalCommandProof(ctx, tx, owner, r.CommandID, digest)
	if err != nil {
		return step, "", err
	}
	if (step.State != "barrier_committed" && step.State != "running") || r.EffectOrdinal < step.Cursor || r.EffectOrdinal >= step.Cursor+16 {
		return step, "", soloCompensationRecovery()
	}
	proofOwner := owner
	proofOwner.epoch = epoch
	var retained soloWithdrawalEffect
	if err = s.soloWithdrawalDecode(ctx, tx, proofOwner, payload, &retained); err != nil {
		return step, "", err
	}
	got, _, err := s.soloSealPayload(ctx, tx, proofOwner, payload, epoch)
	if err != nil || got != payloadDigest || !reflect.DeepEqual(retained, r.Effect) {
		return step, "", soloCompensationRecovery()
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_support_barriers WHERE command_id=? AND target_ref_id=? AND revision=?)`, r.CommandID, r.Effect.TargetRefID, r.Effect.TargetRevision).Scan(&exists); err != nil {
		return step, "", err
	}
	if !exists {
		return step, "", soloCompensationRecovery()
	}
	return step, preview, nil
}

// applySoloCompensation appends canonical history and a sealed compensation
// receipt in the caller's transaction; it never commits or enrolls a new session.
func (s *Store) applySoloCompensation(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, r soloCompensationApplyRequest) (soloCompensationApplyResult, error) {
	var zero soloCompensationApplyResult
	if tx == nil || r.Admission == nil || domain.ValidateSoloID(r.CommandID) != nil || domain.ValidateSoloID(r.EffectID) != nil || r.EffectOrdinal < 1 {
		return zero, domain.Invalid("trusted compensation admission required")
	}
	step, preview, err := s.soloCompensationAccepted(ctx, tx, owner, r)
	if err != nil {
		return zero, err
	}
	owner, snapshot, write, deadline, err := s.correctAuthority(ctx, tx, owner, &owner, owner.epoch)
	if err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalSources(ctx, tx, owner, r.Effect.Sources, &deadline, r.Effect.Target.Kind == "relation"); err != nil {
		return zero, err
	}
	if r.Effect.Target.Kind != "atom" && r.Effect.Target.Kind != "relation" {
		return zero, domain.Fail("unsupported_effect", "atom compensation requires atom or relation target")
	}
	head, err := soloCompensationHead(r.Heads, r.Effect.TargetRefID, r.Effect.Target)
	if err != nil {
		return zero, err
	}
	if _, ok := write.Permissions[r.Effect.Target.ID]; !ok {
		return zero, domain.Fail("policy_rejected", "compensation target write authority unavailable")
	}
	resolve := snapshot.Resolve
	if owner.kind == "client" {
		resolve = snapshot.ResolveProjectOnly
	}
	read, err := resolve(owner.principal, &owner.selector, "get", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	if err = soloCompensationReadable(ctx, tx, read, r.Effect.Target.ID); err != nil {
		return zero, err
	}
	image, err := s.readSoloAtomImage(ctx, tx, r.Effect.Target.ID)
	if err != nil {
		return zero, err
	}
	if !image.Present || image.Atom.Revision != head {
		return zero, domain.Fail("conflict", "compensation target revision changed")
	}
	before := image.Atom
	after := before
	fields := []string{}
	switch r.Effect.Kind {
	case "field":
		proofOwner := owner
		proofOwner.id = r.Effect.SessionID
		p, e := s.planSoloAtomCompensationUsing(ctx, tx, proofOwner, r.Effect.SessionOrdinal)
		if e != nil {
			return zero, e
		}
		if p.TargetID != before.ID || p.ExpectedRevision != head {
			return zero, soloCompensationRecovery()
		}
		var inverse soloFieldInverse
		if soloCompensationDecode(r.Effect.Inverse, &inverse) != nil || inverse.Version != "solo-field-inverse/v1" || !slices.Equal(inverse.Fields, p.Fields) || len(inverse.Before) != len(p.Fields) || len(inverse.After) != len(p.Fields) {
			return zero, soloCompensationRecovery()
		}
		fields = slices.Clone(p.Fields)
		for _, f := range fields {
			old, ok := inverse.Before[f]
			if !ok {
				return zero, soloCompensationRecovery()
			}
			current, ok := inverse.After[f]
			if !ok {
				return zero, soloCompensationRecovery()
			}
			wantOld, e := soloCompensationField(p.Restored, f)
			if e != nil {
				return zero, e
			}
			wantCurrent, e := soloCompensationField(p.Current, f)
			if e != nil {
				return zero, e
			}
			if !soloCompensationJSONEqual(old, wantOld) || !soloCompensationJSONEqual(current, wantCurrent) {
				return zero, domain.Fail("conflict", "accepted inverse fields changed")
			}
		}
		after = p.Restored
	case "create", "edge":
		if err = s.soloCompensationCreation(ctx, tx, owner, r, image); err != nil {
			return zero, err
		}
		fields = []string{"atom.status"}
		after.Status = "invalidated"
	default:
		return zero, domain.Fail("unsupported_effect", "unknown typed atom inverse")
	}
	if slices.Contains(fields, "atom.value") {
		after.Value.Revision = before.Value.Revision + 1
		if after.Value.Revision < 1 || after.Value.Validate() != nil {
			return zero, soloCompensationRecovery()
		}
	}
	after.Revision = before.Revision + 1
	if after.Revision < 1 {
		return zero, soloCompensationRecovery()
	}
	after.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	proof := soloCompensationAtomReceipt{Version: "solo-compensation-atom/v1", CommandID: r.CommandID, EffectOrdinal: r.EffectOrdinal, EventID: r.EffectID, Target: r.Effect.Target, Fields: fields, Before: before, After: after}
	if err = admitAuthorization(ctx, r.Admission, proof); err != nil {
		return zero, err
	}
	if _, _, _, _, err = s.correctAuthority(ctx, tx, owner, &owner, owner.epoch); err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalSources(ctx, tx, owner, r.Effect.Sources, &deadline, r.Effect.Target.Kind == "relation"); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, domain.Fail("policy_rejected", "compensation lease expired")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE atoms SET status=?,importance=?,confidence=?,valid_from=?,valid_until=?,updated_at=?,revision=? WHERE id=? AND revision=? AND authorization_model='scope-policy-v1'`, after.Status, after.Importance, after.Confidence, micros(after.ValidFrom), micros(after.ValidUntil), after.UpdatedAt.UnixMicro(), after.Revision, after.ID, before.Revision)
	if err != nil {
		return zero, err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return zero, domain.Fail("conflict", "compensation target revision changed")
	}
	if slices.Contains(fields, "atom.value") {
		raw, e := json.Marshal(after.Value)
		if e != nil {
			return zero, e
		}
		result, e := tx.ExecContext(ctx, `UPDATE atom_value_profiles SET profile=? WHERE atom_id=?`, string(raw), after.ID)
		if e != nil {
			return zero, e
		}
		n, e = result.RowsAffected()
		if e != nil || n != 1 {
			return zero, soloCompensationRecovery()
		}
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,'updated',?,1,?)`, r.EffectID, r.CommandID, after.Scope.Key(), after.ID, after.Revision, after.UpdatedAt.UnixMicro(), string(raw)); err != nil {
		return zero, err
	}
	if err = s.captureSoloEventAuthority(ctx, tx, r.EffectID, func(candidate any) error {
		return admitAuthorization(ctx, r.Admission, candidate)
	}); err != nil {
		return zero, err
	}
	postOwner, _, _, _, err := s.correctAuthority(ctx, tx, owner, &owner, owner.epoch+1)
	if err != nil {
		return zero, err
	}
	if err = s.soloWithdrawalSources(ctx, tx, postOwner, r.Effect.Sources, &deadline, r.Effect.Target.Kind == "relation"); err != nil {
		return zero, err
	}
	if !time.Now().Before(deadline) {
		return zero, domain.Fail("policy_rejected", "compensation lease expired")
	}
	sources := slices.Clone(r.Effect.Sources)
	sources = append(sources, soloPayloadSource{TargetRefID: r.Effect.TargetRefID, Revision: after.Revision, Role: "privacy"})
	payload, err := newSoloSourcedPayload(s.identity, owner.principal, owner.selector.CurrentProject, step.Epoch, after.UpdatedAt.UnixMicro(), proof, sources)
	if err != nil {
		return zero, err
	}
	if err = insertSoloPayload(ctx, tx, payload); err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_compensation_receipts(command_id,effect_ordinal,preview_id,event_id,target_ref_id,resulting_revision,result_payload_id) VALUES(?,?,?,?,?,?,?)`, r.CommandID, r.EffectOrdinal, preview, r.EffectID, r.Effect.TargetRefID, after.Revision, payload.ID); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return soloCompensationApplyResult{Target: r.Effect.Target, Before: before.Revision, After: after.Revision, EventID: r.EffectID, ResultPayloadID: payload.ID, EpochDelta: 1, Heads: []soloWithdrawalHead{{TargetRefID: r.Effect.TargetRefID, Target: r.Effect.Target, Revision: after.Revision}}}, nil
}

func soloCompensationField(atom domain.Atom, field string) (json.RawMessage, error) {
	var v any
	switch field {
	case "atom.confidence":
		v = atom.Confidence
	case "atom.importance":
		v = atom.Importance
	case "atom.valid_from":
		v = atom.ValidFrom
	case "atom.valid_until":
		v = atom.ValidUntil
	case "atom.value":
		v = atom.Value
	case "atom.status":
		v = atom.Status
	default:
		return nil, soloCompensationRecovery()
	}
	return json.Marshal(v)
}
func soloCompensationJSONEqual(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// A compensation is a known writer only through its sealed accepted-command
// receipt. Reconstruct attempted fields, including equal writes, rather than
// inferring them from differences in successive event bodies.
func (s *Store) soloCompensationReceiptWrites(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, read scopepolicy.Decision, before domain.Atom, event soloCompensationHistory) ([]string, bool, error) {
	var command, payload, principal, project, ref, kind string
	var ordinal, epoch, resulting int64
	err := tx.QueryRowContext(ctx, `SELECT r.command_id,r.effect_ordinal,r.result_payload_id,c.principal,c.project_scope,r.target_ref_id,r.resulting_revision,p.policy_epoch,e.inverse_kind FROM solo_compensation_receipts r JOIN solo_commands c USING(command_id) JOIN solo_payloads p ON p.payload_id=r.result_payload_id JOIN solo_preview_effects e ON e.preview_id=r.preview_id AND e.ordinal=r.effect_ordinal WHERE r.event_id=? AND c.operation='withdraw.apply' AND c.preview_id=r.preview_id AND e.disposition='apply' AND e.target_ref_id=r.target_ref_id`, event.id).Scan(&command, &ordinal, &payload, &principal, &project, &ref, &resulting, &epoch, &kind)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if event.kind != "updated" || event.command != command || resulting != event.atom.Revision || project != owner.selector.CurrentProject {
		return nil, true, soloCompensationRecovery()
	}
	proofOwner := owner
	proofOwner.principal = principal
	raw, _, _, err := s.soloCompensationPayload(ctx, tx, proofOwner, read, payload, epoch)
	if err != nil {
		return nil, true, err
	}
	var receipt soloCompensationAtomReceipt
	if soloCompensationDecode(raw, &receipt) != nil || receipt.Version != "solo-compensation-atom/v1" || receipt.CommandID != command || receipt.EffectOrdinal != ordinal || receipt.EventID != event.id || receipt.Target.ID != before.ID || (receipt.Target.Kind != "atom" && receipt.Target.Kind != "relation") || !soloCompensationSameAtom(receipt.Before, before) || !soloCompensationSameAtom(receipt.After, event.atom) {
		return nil, true, soloCompensationRecovery()
	}
	var actualRef string
	err = tx.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE target_kind=? AND target_id=?`, receipt.Target.Kind, receipt.Target.ID).Scan(&actualRef)
	if err != nil || actualRef != ref {
		return nil, true, soloCompensationRecovery()
	}
	if !slices.IsSorted(receipt.Fields) || len(slices.Compact(slices.Clone(receipt.Fields))) != len(receipt.Fields) {
		return nil, true, soloCompensationRecovery()
	}
	var acceptedPayload string
	var acceptedEpoch int64
	if err = tx.QueryRowContext(ctx, `SELECT e.payload_id,p.policy_epoch FROM solo_preview_effects e JOIN solo_payloads p ON p.payload_id=e.payload_id WHERE e.preview_id=(SELECT preview_id FROM solo_commands WHERE command_id=?) AND e.ordinal=?`, command, ordinal).Scan(&acceptedPayload, &acceptedEpoch); err != nil {
		return nil, true, err
	}
	raw, _, _, err = s.soloCompensationPayload(ctx, tx, proofOwner, read, acceptedPayload, acceptedEpoch)
	if err != nil {
		return nil, true, err
	}
	var accepted soloWithdrawalEffect
	if soloCompensationDecode(raw, &accepted) != nil || accepted.Target != receipt.Target || accepted.TargetRefID != ref || accepted.Kind != kind {
		return nil, true, soloCompensationRecovery()
	}
	if kind == "field" {
		var inverse soloFieldInverse
		if soloCompensationDecode(accepted.Inverse, &inverse) != nil || inverse.Version != "solo-field-inverse/v1" || !slices.Equal(inverse.Fields, receipt.Fields) {
			return nil, true, soloCompensationRecovery()
		}
		for _, field := range receipt.Fields {
			want, ok := inverse.Before[field]
			if !ok {
				return nil, true, soloCompensationRecovery()
			}
			restored := receipt.After
			if field == "atom.value" {
				var retained domain.ValueProfile
				if json.Unmarshal(want, &retained) != nil {
					return nil, true, soloCompensationRecovery()
				}
				restored.Value.Revision = retained.Revision
			}
			actual, e := soloCompensationField(restored, field)
			if e != nil || !soloCompensationJSONEqual(actual, want) {
				return nil, true, soloCompensationRecovery()
			}
		}
	} else if (kind != "create" && kind != "edge") || !slices.Equal(receipt.Fields, []string{"atom.status"}) || receipt.After.Status != "invalidated" {
		return nil, true, soloCompensationRecovery()
	}
	expected := before
	expected.Revision, expected.UpdatedAt = event.atom.Revision, event.atom.UpdatedAt
	for _, field := range receipt.Fields {
		switch field {
		case "atom.value":
			expected.Value = receipt.After.Value
			if expected.Value.Revision != before.Value.Revision+1 || expected.Value.Validate() != nil {
				return nil, true, soloCompensationRecovery()
			}
		case "atom.status":
			expected.Status = receipt.After.Status
		case "atom.confidence":
			expected.Confidence = receipt.After.Confidence
		case "atom.importance":
			expected.Importance = receipt.After.Importance
		case "atom.valid_from":
			expected.ValidFrom = receipt.After.ValidFrom
		case "atom.valid_until":
			expected.ValidUntil = receipt.After.ValidUntil
		default:
			return nil, true, soloCompensationRecovery()
		}
	}
	if !soloCompensationSameAtom(expected, event.atom) {
		return nil, true, soloCompensationRecovery()
	}
	return slices.Clone(receipt.Fields), true, nil
}

// Retained images encode the complete postimage but not the private metadata
// captured for authority checks. Compare every retained field independently of
// that in-memory proof; its source closure is checked separately by the caller.
func soloCompensationSameImage(a, b soloAtomImage) bool {
	a.authority, b.authority = nil, nil
	return reflect.DeepEqual(a, b)
}

func (s *Store) soloCompensationCreation(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, r soloCompensationApplyRequest, image soloAtomImage) error {
	var inverse soloTypedInverse
	if soloCompensationDecode(r.Effect.Inverse, &inverse) != nil || inverse.Kind != r.Effect.Kind || inverse.Target != r.Effect.Target || inverse.ExpectedHead != r.Effect.ExpectedHead || inverse.Atom == nil || !soloCompensationSameImage(*inverse.Atom, image) || image.Atom.Revision != 1 || image.Atom.Status != "active" {
		return domain.Fail("conflict", "creation inverse postimage changed")
	}
	proofOwner := owner
	proofOwner.id = r.Effect.SessionID
	e, err := s.soloTypedEffect(ctx, tx, proofOwner, r.Effect.SessionOrdinal)
	if err != nil {
		return err
	}
	var before, after soloAtomImage
	var fields []string
	if err = s.soloTypedImages(ctx, tx, proofOwner, e, &before, &after, &fields); err != nil {
		return err
	}
	if e.kind != r.Effect.Kind || e.target != r.Effect.Target || e.revision != 1 || before.Present || !soloCompensationSameImage(after, image) {
		return soloCompensationRecovery()
	}
	original, err := soloCompensationEvent(ctx, tx, image.Atom.ID, 1)
	if err != nil {
		return err
	}
	if len(original.atom.Tags) == 0 && len(image.Atom.Tags) == 0 {
		original.atom.Tags = image.Atom.Tags
	}
	if original.kind != "created" || !soloCompensationSameAtom(original.atom, image.Atom) {
		return soloCompensationRecovery()
	}
	var bound int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE id=? AND (id=? OR command_id=? OR EXISTS(SELECT 1 FROM memory_effect_outputs o WHERE o.receipt_id=? AND o.atom_id=events.atom_id AND o.revision=events.atom_revision) OR EXISTS(SELECT 1 FROM supersession_commands c WHERE c.principal=? AND c.command_id=? AND c.relation_event=events.id AND c.relation_id=events.atom_id) OR EXISTS(SELECT 1 FROM contradiction_commands c WHERE c.principal=? AND c.command_id=? AND c.relation_event=events.id AND c.relation_id=events.atom_id))`, original.id, e.origin, e.origin, e.origin, owner.principal, e.origin, owner.principal, e.origin).Scan(&bound); err != nil || bound != 1 {
		return soloCompensationRecovery()
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	if r.Effect.Kind == "edge" {
		for _, endpoint := range after.Object.Guard.Endpoints {
			var retained int64
			for _, source := range e.sources {
				var id string
				if tx.QueryRowContext(ctx, `SELECT coalesce(target_id,'') FROM solo_targets WHERE target_ref_id=? AND target_kind='atom'`, source.TargetRefID).Scan(&id) == nil && id == endpoint && source.Revision > retained {
					retained = source.Revision
				}
			}
			current, ok := snapshot.Objects[endpoint]
			if !ok || retained < 1 {
				return soloCompensationRecovery()
			}
			if current.Revision != retained {
				// Only this command's prior exact inverse can move an endpoint fence.
				var ref string
				if err = tx.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE target_kind='atom' AND target_id=?`, endpoint).Scan(&ref); err != nil {
					return soloCompensationRecovery()
				}
				head, e := soloCompensationHead(r.Heads, ref, domain.SoloTarget{Kind: "atom", ID: endpoint})
				if e != nil || head != current.Revision {
					return domain.Fail("conflict", "edge endpoint changed")
				}
				var receipt bool
				if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_compensation_receipts c JOIN solo_preview_effects p ON p.preview_id=c.preview_id AND p.ordinal=c.effect_ordinal JOIN solo_session_effects e ON e.session_id=p.session_id AND e.ordinal=p.session_effect_ordinal WHERE c.command_id=? AND c.target_ref_id=? AND c.resulting_revision=? AND c.effect_ordinal<? AND e.origin_kind=? AND e.origin_id=?)`, r.CommandID, ref, head, r.EffectOrdinal, r.Effect.OriginKind, r.Effect.OriginID).Scan(&receipt); err != nil {
					return err
				}
				if !receipt {
					return domain.Fail("conflict", "edge endpoint changed independently")
				}
			}
		}
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	if err = p.atom(ctx, tx, domain.ErasureTarget{Kind: "atom", ID: image.Atom.ID, ExpectedRevision: 1}); err != nil {
		return err
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return err
	}
	if err = p.validateAuthority(ctx); err != nil {
		return err
	}
	resolve := p.snapshot.Resolve
	if owner.kind == "client" {
		resolve = p.snapshot.ResolveProjectOnly
	}
	read, err := resolve(owner.principal, &owner.selector, "get", time.Now().UTC())
	if err != nil {
		return err
	}
	for id := range p.authority {
		if !episodePermitted(p.snapshot, read, p.snapshot.Objects[id]) {
			return domain.Fail("policy_rejected", "dependency frontier read authority unavailable")
		}
	}
	current, _, err := p.closure()
	if err != nil {
		return err
	}
	for _, subject := range current.Authorities {
		if err = erasureIdentityAvailable(ctx, tx, subject.Kind, subject.ID); err != nil {
			return soloCompensationRecovery()
		}
	}
	var accepted erasureClosure
	if soloCompensationDecode(r.Effect.Frontier, &accepted) != nil {
		return soloCompensationRecovery()
	}
	known := map[erasureObjectKey]erasureObject{}
	for _, o := range accepted.Objects {
		known[o.erasureObjectKey] = o
	}
	serialization := map[erasureObjectKey]bool{}
	for _, o := range current.Objects {
		if want, ok := known[o.erasureObjectKey]; ok {
			if !reflect.DeepEqual(want, o) {
				return domain.Fail("conflict", "creation dependency changed")
			}
			delete(known, o.erasureObjectKey)
			continue
		}
		if o.Kind != "solo_payload" {
			return domain.Fail("conflict", "creation has independent later use")
		}
		var own bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=? AND (c.request_payload_id=? OR EXISTS(SELECT 1 FROM solo_command_steps x WHERE x.command_id=c.command_id AND ? IN(x.postcondition_payload_id,x.result_payload_id)) OR EXISTS(SELECT 1 FROM solo_compensation_receipts x WHERE x.command_id=c.command_id AND x.result_payload_id=?) OR EXISTS(SELECT 1 FROM solo_previews p WHERE p.preview_id=c.preview_id AND (? IN(p.selector_payload_id,p.witness_payload_id) OR EXISTS(SELECT 1 FROM solo_preview_seals z WHERE z.preview_id=p.preview_id AND z.coverage_payload_id=?) OR EXISTS(SELECT 1 FROM solo_preview_effects z WHERE z.preview_id=p.preview_id AND z.payload_id=?) OR EXISTS(SELECT 1 FROM solo_command_steps z WHERE z.command_id=p.command_id AND z.result_payload_id=?)))))`, r.CommandID, o.ID, o.ID, o.ID, o.ID, o.ID, o.ID, o.ID).Scan(&own)
		if err != nil {
			return err
		}
		if !own {
			// A retained preview of this same effect (an earlier or a further
			// withdraw.preview of the session or of this memory) is a
			// serialization of the effect, exactly as planning treats it
			// (soloTypedAtom), never a later use of the memory.
			if own, err = s.soloCompensationPreviewCopy(ctx, tx, owner, r.Effect, o.ID); err != nil {
				return err
			}
		}
		if !own {
			return domain.Fail("conflict", "creation has independent later use")
		}
		serialization[o.erasureObjectKey] = true
	}
	if len(known) != 0 {
		return soloCompensationRecovery()
	}
	for _, edge := range current.Edges {
		if !serialization[edge.From] && !serialization[edge.To] && !slices.Contains(accepted.Edges, edge) {
			return domain.Fail("conflict", "creation dependency changed")
		}
	}
	return nil
}
