package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloAtomCompensation is an in-transaction plan, not an executable receipt.
// The caller must hold the authority read lock, retain its transaction, and fence
// authority/head revisions again before admitting and publishing compensation.
// Revision/time advancement and canonical event publication belong to apply.
type soloAtomCompensation struct {
	TargetID          string
	ExpectedRevision  int64
	Fields            []string
	Current, Restored domain.Atom
	HistoryEvents     []string
}

func soloCompensationRecovery() error {
	return domain.Fail("recovery_required", "retained typed compensation proof is unavailable")
}

func soloCompensationDecode(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return soloCompensationRecovery()
	}
	return nil
}

// planSoloAtomCompensation supports retained field effects only. It derives
// attempted writes from known canonical writers, including equal-value writes;
// changed snapshot keys alone never prove that later work was independent.
func (s *Store) planSoloAtomCompensation(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, ordinal int64) (soloAtomCompensation, error) {
	var zero soloAtomCompensation
	if err := owner.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	return s.planSoloAtomCompensationUsing(ctx, tx, owner, ordinal)
}

// The caller has proved the original current grant and exact own-write epoch.
func (s *Store) planSoloAtomCompensationUsing(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, ordinal int64) (soloAtomCompensation, error) {
	var zero soloAtomCompensation
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, err
	}
	resolve := snapshot.Resolve
	if owner.kind == "client" {
		resolve = snapshot.ResolveProjectOnly
	}
	read, err := resolve(owner.principal, &owner.selector, "get", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	write, err := resolve(owner.principal, &owner.selector, "write", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	var kind, targetKind, targetID, fieldsID, afterID, afterDigest, originID string
	var beforeID, beforeDigest sql.NullString
	var epoch, revision int64
	err = tx.QueryRowContext(ctx, `SELECT e.effect_kind,t.target_kind,t.target_id,e.target_revision,e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id,e.before_digest,e.after_digest,a.policy_epoch,e.origin_id FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) JOIN solo_session_admissions a USING(admission_id) WHERE e.session_id=? AND e.ordinal=? AND a.session_id=e.session_id AND a.origin_kind=e.origin_kind AND a.origin_id=e.origin_id`, owner.id, ordinal).Scan(&kind, &targetKind, &targetID, &revision, &fieldsID, &beforeID, &afterID, &beforeDigest, &afterDigest, &epoch, &originID)
	if err != nil {
		return zero, soloCompensationRecovery()
	}
	if kind != "field" || targetKind != "atom" {
		return zero, domain.Fail("unsupported_effect", "typed atom field compensation requires an atom field effect")
	}
	if !beforeID.Valid || !beforeDigest.Valid {
		return zero, soloCompensationRecovery()
	}
	if err = soloCompensationReadable(ctx, tx, read, targetID); err != nil {
		return zero, err
	}
	if _, ok := write.Permissions[targetID]; !ok {
		return zero, domain.Fail("policy_rejected", "compensation target write authority unavailable")
	}
	// Check every dependency before readSoloAtomImage can hydrate a canonical copy.
	queue := []string{targetID}
	seen := map[string]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(seen) > 256 {
			return zero, soloCompensationRecovery()
		}
		if err = soloCompensationReadable(ctx, tx, read, id); err != nil {
			return zero, err
		}
		object, ok := snapshot.Objects[id]
		if !ok {
			return zero, soloCompensationRecovery()
		}
		for _, source := range object.Guard.Sources {
			queue = append(queue, source.ID)
		}
		queue = append(queue, object.Guard.Endpoints...)
	}
	var before, after soloAtomImage
	var declared []string
	union := map[soloPayloadSource]bool{}
	for _, item := range []struct {
		id, digest string
		out        any
	}{{fieldsID, "", &declared}, {beforeID.String, beforeDigest.String, &before}, {afterID, afterDigest, &after}} {
		raw, sources, digest, x := s.soloCompensationPayload(ctx, tx, owner, read, item.id, epoch)
		if x != nil {
			return zero, x
		}
		if item.digest != "" && digest != item.digest {
			return zero, soloCompensationRecovery()
		}
		if soloCompensationDecode(raw, item.out) != nil {
			return zero, soloCompensationRecovery()
		}
		for _, source := range sources {
			union[source] = true
		}
	}
	var count int
	var seal string
	if tx.QueryRowContext(ctx, `SELECT source_count,sources_digest FROM solo_effect_seals WHERE session_id=? AND ordinal=?`, owner.id, ordinal).Scan(&count, &seal) != nil {
		return zero, soloCompensationRecovery()
	}
	sources := []soloPayloadSource{}
	rows, err := tx.QueryContext(ctx, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role`, owner.id, ordinal)
	if err != nil {
		return zero, err
	}
	for rows.Next() {
		var source soloPayloadSource
		if rows.Scan(&source.TargetRefID, &source.Revision, &source.Role) != nil {
			rows.Close()
			return zero, soloCompensationRecovery()
		}
		sources = append(sources, source)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, err
	}
	raw, _ := json.Marshal(sources)
	if count != len(sources) || len(union) != len(sources) || seal != soloDigest(raw) {
		return zero, soloCompensationRecovery()
	}
	for _, source := range sources {
		if !union[source] {
			return zero, soloCompensationRecovery()
		}
	}
	if !before.Present || !after.Present || before.Atom.ID != targetID || after.Atom.ID != targetID || before.Atom.Revision+1 != revision || after.Atom.Revision != revision || before.Object.ID != targetID || after.Object.ID != targetID || before.Object.Revision != revision-1 || after.Object.Revision != revision {
		return zero, soloCompensationRecovery()
	}
	changed, x := soloAtomFields(before, after)
	if x != nil || !reflect.DeepEqual(declared, changed) {
		return zero, soloCompensationRecovery()
	}
	// These are the only field paths this planner can restore. Housekeeping is
	// verified but never restored to an earlier revision or timestamp.
	for _, field := range declared {
		switch field {
		case "atom.confidence", "atom.importance", "atom.valid_from", "atom.valid_until", "atom.value", "atom.status", "atom.revision", "atom.updated_at", "object.Revision":
		default:
			return zero, domain.Fail("unsupported_effect", "unknown atom compensation field path")
		}
	}
	oldObject, newObject := before.Object, after.Object
	newObject.Revision = oldObject.Revision
	if !reflect.DeepEqual(oldObject, newObject) {
		return zero, soloCompensationRecovery()
	}
	prior, err := soloCompensationEvent(ctx, tx, targetID, revision-1)
	if err != nil || !soloCompensationSameAtom(prior.atom, before.Atom) {
		return zero, soloCompensationRecovery()
	}
	original, err := soloCompensationEvent(ctx, tx, targetID, revision)
	if err != nil || !soloCompensationSameAtom(original.atom, after.Atom) {
		return zero, soloCompensationRecovery()
	}
	var originBound bool
	if tx.QueryRowContext(ctx, `SELECT ?=? OR EXISTS(SELECT 1 FROM supersession_commands WHERE principal=? AND command_id=? AND (old_event=? OR new_event=?)) OR EXISTS(SELECT 1 FROM contradiction_commands WHERE principal=? AND command_id=? AND (left_event=? OR right_event=?))`, originID, original.id, owner.principal, originID, original.id, original.id, owner.principal, originID, original.id, original.id).Scan(&originBound) != nil || !originBound {
		return zero, soloCompensationRecovery()
	}
	fields, err := s.soloCompensationWrites(ctx, tx, owner, read, prior.atom, original)
	if err != nil {
		return zero, err
	}
	head, err := s.readSoloAtomImage(ctx, tx, targetID)
	if err != nil || !head.Present || head.Atom.Revision < revision || head.Atom.Revision-revision > 1024 {
		return zero, soloCompensationRecovery()
	}
	plan := soloAtomCompensation{TargetID: targetID, ExpectedRevision: head.Atom.Revision, Fields: fields, Current: head.Atom, Restored: head.Atom, HistoryEvents: []string{prior.id, original.id}}
	last := original.atom
	// Offset iteration stays bounded even when the last revision is MaxInt64.
	for offset := int64(1); offset <= head.Atom.Revision-revision; offset++ {
		n := revision + offset
		event, x := soloCompensationEvent(ctx, tx, targetID, n)
		if x != nil {
			return zero, x
		}
		written, x := s.soloCompensationWrites(ctx, tx, owner, read, last, event)
		if x != nil {
			return zero, x
		}
		for _, field := range written {
			if slices.Contains(fields, field) {
				return zero, domain.Fail("conflict", "intervening canonical writer overlaps compensated fields")
			}
		}
		plan.HistoryEvents = append(plan.HistoryEvents, event.id)
		last = event.atom
	}
	if !soloCompensationSameAtom(last, head.Atom) {
		return zero, soloCompensationRecovery()
	}
	for _, field := range fields {
		switch field {
		case "atom.confidence":
			plan.Restored.Confidence = before.Atom.Confidence
		case "atom.importance":
			plan.Restored.Importance = before.Atom.Importance
		case "atom.valid_from":
			plan.Restored.ValidFrom = before.Atom.ValidFrom
		case "atom.valid_until":
			plan.Restored.ValidUntil = before.Atom.ValidUntil
		case "atom.value":
			plan.Restored.Value = before.Atom.Value
		case "atom.status":
			plan.Restored.Status = before.Atom.Status
		default:
			return zero, domain.Fail("unsupported_effect", "unsupported typed compensation writer")
		}
	}
	// Restored contains before-values; apply must allocate a new value-profile
	// revision too. It must never publish this historical profile revision verbatim.
	return plan, nil
}

func soloCompensationReadable(ctx context.Context, tx *sql.Tx, read scopepolicy.Decision, id string) error {
	var erased bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='atom' AND object_id=?)`, id).Scan(&erased); err != nil {
		return err
	}
	if erased {
		return soloCompensationRecovery()
	}
	if _, ok := read.Permissions[id]; !ok {
		return domain.Fail("policy_rejected", "compensation source read authority unavailable")
	}
	return nil
}

// Metadata authorization and logical erasure checks precede envelope hydration.
func (s *Store) soloCompensationPayload(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, read scopepolicy.Decision, id string, epoch int64) (json.RawMessage, []soloPayloadSource, string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT t.target_kind,t.target_id FROM solo_payload_sources x JOIN solo_targets t USING(target_ref_id) WHERE x.payload_id=?`, id)
	if err != nil {
		return nil, nil, "", err
	}
	ids := []string{}
	for rows.Next() {
		var kind string
		var target sql.NullString
		if rows.Scan(&kind, &target) != nil {
			rows.Close()
			return nil, nil, "", soloCompensationRecovery()
		}
		if kind != "atom" && kind != "relation" {
			rows.Close()
			return nil, nil, "", soloCompensationRecovery()
		}
		ids = append(ids, target.String)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, nil, "", err
	}
	for _, target := range ids {
		if err = soloCompensationReadable(ctx, tx, read, target); err != nil {
			return nil, nil, "", err
		}
	}
	digest, sources, err := s.soloSealPayload(ctx, tx, owner, id, epoch)
	if err != nil {
		return nil, nil, "", soloCompensationRecovery()
	}
	var content []byte
	if tx.QueryRowContext(ctx, `SELECT CASE WHEN payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='solo_payload' AND object_id=p.payload_id) THEN content END FROM solo_payloads p WHERE payload_id=?`, id).Scan(&content) != nil || len(content) == 0 {
		return nil, nil, "", soloCompensationRecovery()
	}
	var envelope struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(content, &envelope) != nil {
		return nil, nil, "", soloCompensationRecovery()
	}
	return envelope.Value, sources, digest, nil
}

type soloCompensationHistory struct {
	id, command, kind string
	at                int64
	atom              domain.Atom
}

func soloCompensationEvent(ctx context.Context, tx *sql.Tx, id string, revision int64) (soloCompensationHistory, error) {
	var e soloCompensationHistory
	var raw []byte
	var version int
	var scope string
	err := tx.QueryRowContext(ctx, `SELECT e.id,e.command_id,e.kind,e.occurred_at,e.payload_version,e.scope_key,CASE WHEN NOT EXISTS(SELECT 1 FROM erasure_objects o WHERE (o.object_kind='atom_event' AND o.object_id=e.id) OR (o.object_kind='atom' AND o.object_id=e.atom_id)) THEN e.payload END FROM events e WHERE e.atom_id=? AND e.atom_revision=?`, id, revision).Scan(&e.id, &e.command, &e.kind, &e.at, &version, &scope, &raw)
	if err != nil || len(raw) == 0 || version != 1 || soloCompensationDecode(raw, &e.atom) != nil || e.atom.ID != id || e.atom.Revision != revision || e.atom.Scope.Key() != scope || e.atom.UpdatedAt.UnixMicro() != e.at {
		return e, soloCompensationRecovery()
	}
	return e, nil
}
func soloCompensationSameAtom(a, b domain.Atom) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}

// Known writers are established by immutable command/event bindings and exact
// typed postimage reconstruction, not by a guessed diff of successive values.
func (s *Store) soloCompensationWrites(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, read scopepolicy.Decision, before domain.Atom, e soloCompensationHistory) ([]string, error) {
	if e.atom.Revision != before.Revision+1 || e.atom.ID != before.ID {
		return nil, soloCompensationRecovery()
	}
	expected := before
	expected.Revision = e.atom.Revision
	expected.UpdatedAt = e.atom.UpdatedAt
	var role string
	var bound int
	err := tx.QueryRowContext(ctx, `SELECT p.role FROM supersession_participant_events p JOIN supersession_commands c ON c.principal=p.principal AND c.command_id=p.command_id WHERE p.event_id=? AND p.atom_id=? AND c.correlation_id=? AND c.recorded_at=? AND ((p.role='old' AND c.old_event=p.event_id AND c.old_id=p.atom_id AND c.old_revision=?) OR (p.role='new' AND c.new_event=p.event_id AND c.new_id=p.atom_id AND c.new_revision=?))`, e.id, e.atom.ID, e.command, e.at, e.atom.Revision, e.atom.Revision).Scan(&role)
	if err == nil {
		fields := []string{}
		if role == "old" {
			if e.kind != "superseded" || before.Status != "active" {
				return nil, soloCompensationRecovery()
			}
			expected.Status = "superseded"
			fields = []string{"atom.status"}
		} else if role != "new" || e.kind != "updated" {
			return nil, soloCompensationRecovery()
		}
		if !soloCompensationSameAtom(expected, e.atom) {
			return nil, soloCompensationRecovery()
		}
		return fields, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM contradiction_participant_events p JOIN contradiction_commands c ON c.principal=p.principal AND c.command_id=p.command_id WHERE p.event_id=? AND p.atom_id=? AND c.correlation_id=? AND c.recorded_at=? AND ((c.left_event=p.event_id AND c.left_id=p.atom_id AND c.left_revision=?) OR (c.right_event=p.event_id AND c.right_id=p.atom_id AND c.right_revision=?))`, e.id, e.atom.ID, e.command, e.at, e.atom.Revision, e.atom.Revision).Scan(&bound)
	if err != nil {
		return nil, err
	}
	if bound == 1 {
		if e.kind != "contradicted" || !soloCompensationSameAtom(expected, e.atom) {
			return nil, soloCompensationRecovery()
		}
		return []string{}, nil
	}
	if fields, present, err := s.soloCompensationReceiptWrites(ctx, tx, owner, read, before, e); present || err != nil {
		return fields, err
	}
	if e.kind != "updated" || e.command != e.id {
		return nil, soloCompensationRecovery()
	}
	var payload, principal, project string
	var epoch int64
	err = tx.QueryRowContext(ctx, `SELECT a.origin_payload_id,s.principal,s.project_scope,a.policy_epoch FROM solo_session_admissions a JOIN solo_sessions s USING(session_id) WHERE a.origin_kind='direct' AND a.origin_id=?`, e.id).Scan(&payload, &principal, &project, &epoch)
	if err != nil || project != owner.selector.CurrentProject {
		return nil, soloCompensationRecovery()
	}
	proofOwner := owner
	proofOwner.principal = principal
	raw, _, _, err := s.soloCompensationPayload(ctx, tx, proofOwner, read, payload, epoch)
	if err != nil {
		return nil, err
	}
	var origin struct {
		Kind     string               `json:"kind"`
		OriginID string               `json:"origin_id"`
		Act      domain.ValueRevision `json:"act"`
	}
	if soloCompensationDecode(raw, &origin) != nil || origin.Kind != "direct" || origin.OriginID != e.id {
		return nil, soloCompensationRecovery()
	}
	request, err := domain.NormalizeValueRevision(origin.Act)
	if err != nil || !reflect.DeepEqual(request, origin.Act) || request.ObjectID != before.ID || request.ExpectedRevision != before.Revision || before.Status != "active" || before.Value.RecurrenceRoots != nil {
		return nil, soloCompensationRecovery()
	}
	expected.Value.Revision++
	expected.Value.Durability = request.Value.Durability
	expected.Value.Utility = request.Value.Utility
	expected.Value.FreshnessObservedAt = request.Value.FreshnessObservedAt
	expected.Value.Authority = "authenticated_caller"
	expected.Value.Actor = principal
	expected.Value.Evidence = request.Evidence
	expected.Confidence = request.Confidence
	expected.ValidFrom = request.ValidFrom
	expected.ValidUntil = request.ValidUntil
	fields := []string{"atom.confidence", "atom.valid_from", "atom.valid_until", "atom.value"}
	if request.Importance != nil {
		expected.Importance = *request.Importance
		expected.Value.ImportanceOrigin = "caller_asserted"
		fields = append(fields, "atom.importance")
	}
	if expected.Value.Validate() != nil || !soloCompensationSameAtom(expected, e.atom) {
		return nil, soloCompensationRecovery()
	}
	slices.Sort(fields)
	return fields, nil
}
