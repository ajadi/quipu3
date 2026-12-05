package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// Plans are immutable proof inputs, never permission to mutate. Apply must
// reproduce the plan in its transaction and admit the appended inverse.
type soloTypedCompensationPlan struct {
	ExpectedHead int64
	Disposition  string
	Inverse      any
	Sources      []soloPayloadSource
	Frontier     any
}

type soloTypedInverse struct {
	Kind         string            `json:"kind"`
	Target       domain.SoloTarget `json:"target"`
	ExpectedHead int64             `json:"expected_head"`
	Atom         *soloAtomImage    `json:"atom,omitempty"`
	State        *soloStateImage   `json:"state,omitempty"`
}

type soloTypedEffect struct {
	kind, origin, originKind, before, after, fields, afterDigest string
	beforeDigest                                                 sql.NullString
	target                                                       domain.SoloTarget
	revision, epoch, ordinal                                     int64
	sources                                                      []soloPayloadSource
}

func (s *Store) soloTypedEffect(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, ordinal int64) (soloTypedEffect, error) {
	e := soloTypedEffect{sources: []soloPayloadSource{}, ordinal: ordinal}
	var before sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT e.effect_kind,e.origin_id,e.origin_kind,e.target_revision,e.exact_fields_payload_id,e.before_payload_id,e.after_payload_id,e.before_digest,e.after_digest,a.policy_epoch,t.target_kind,coalesce(t.target_id,''),coalesce(t.project_scope,''),coalesce(t.state_kind,''),coalesce(t.entity_id,'') FROM solo_session_effects e JOIN solo_targets t USING(target_ref_id) JOIN solo_session_admissions a USING(admission_id) WHERE e.session_id=? AND e.ordinal=? AND a.session_id=e.session_id AND a.origin_kind=e.origin_kind AND a.origin_id=e.origin_id`, owner.id, ordinal).Scan(&e.kind, &e.origin, &e.originKind, &e.revision, &e.fields, &before, &e.after, &e.beforeDigest, &e.afterDigest, &e.epoch, &e.target.Kind, &e.target.ID, &e.target.ProjectScope, &e.target.StateKind, &e.target.EntityID)
	if err != nil || (!before.Valid && e.kind != "create") || (e.kind == "create" && (before.Valid || e.beforeDigest.Valid)) || e.target.Validate() != nil {
		return e, soloCompensationRecovery()
	}
	e.before = before.String
	var count int
	var digest string
	if tx.QueryRowContext(ctx, `SELECT source_count,sources_digest FROM solo_effect_seals WHERE session_id=? AND ordinal=?`, owner.id, ordinal).Scan(&count, &digest) != nil {
		return e, soloCompensationRecovery()
	}
	rows, err := tx.QueryContext(ctx, `SELECT target_ref_id,revision,role FROM solo_effect_sources WHERE session_id=? AND ordinal=? ORDER BY target_ref_id,revision,role`, owner.id, ordinal)
	if err != nil {
		return e, err
	}
	for rows.Next() {
		var source soloPayloadSource
		if err = rows.Scan(&source.TargetRefID, &source.Revision, &source.Role); err != nil {
			break
		}
		e.sources = append(e.sources, source)
	}
	rowerr := rows.Err()
	rows.Close()
	raw, _ := json.Marshal(e.sources)
	if err != nil || rowerr != nil || count != len(e.sources) || count > 256 || digest != soloDigest(raw) {
		return e, soloCompensationRecovery()
	}
	return e, nil
}

// soloSealPayload verifies the metadata closure and current read policy before
// any body is loaded. An erased receipt's metadata never enables this read.
func (s *Store) soloTypedPayload(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, epoch int64, out any) ([]soloPayloadSource, string, error) {
	digest, sources, err := s.soloSealPayload(ctx, tx, owner, id, epoch)
	if err != nil {
		return nil, "", err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN payload_state='present' AND NOT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='solo_payload' AND object_id=p.payload_id) THEN content END FROM solo_payloads p WHERE payload_id=?`, id).Scan(&raw)
	if err != nil || len(raw) == 0 {
		return nil, "", soloCompensationRecovery()
	}
	var envelope struct {
		Value json.RawMessage `json:"value"`
	}
	if json.Unmarshal(raw, &envelope) != nil || soloCompensationDecode(envelope.Value, out) != nil {
		return nil, "", soloCompensationRecovery()
	}
	return sources, digest, nil
}

func (s *Store) soloTypedImages(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, e soloTypedEffect, before, after any, fields *[]string) error {
	union := map[soloPayloadSource]bool{}
	for _, item := range []struct {
		id, digest string
		out        any
	}{{e.fields, "", fields}, {e.before, e.beforeDigest.String, before}, {e.after, e.afterDigest, after}} {
		if item.id == "" && e.kind == "create" && item.out == before {
			continue
		}
		sources, digest, err := s.soloTypedPayload(ctx, tx, owner, item.id, e.epoch, item.out)
		if err != nil {
			return err
		}
		if item.digest != "" && item.digest != digest {
			return soloCompensationRecovery()
		}
		for _, source := range sources {
			union[source] = true
		}
	}
	if len(union) != len(e.sources) {
		return soloCompensationRecovery()
	}
	for _, source := range e.sources {
		if !union[source] {
			return soloCompensationRecovery()
		}
	}
	return nil
}

func (s *Store) soloTypedCompensation(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, ordinal int64) (soloTypedCompensationPlan, error) {
	var zero soloTypedCompensationPlan
	if err := owner.prepare(ctx, s, tx); err != nil {
		return zero, err
	}
	e, err := s.soloTypedEffect(ctx, tx, owner, ordinal)
	if err != nil {
		return zero, err
	}
	switch e.kind {
	case "create", "edge":
		return s.soloTypedAtom(ctx, tx, owner, e)
	case "state":
		return s.soloTypedState(ctx, tx, owner, e)
	case "support":
		// No enrolled original writer currently produces a support effect. A copied
		// support reference cannot prove creation of an assertion or derived output.
		return zero, soloCompensationRecovery()
	default:
		return zero, domain.Fail("unsupported_effect", "effect requires a different typed compensation planner")
	}
}

func (s *Store) soloTypedAtom(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, e soloTypedEffect) (soloTypedCompensationPlan, error) {
	var zero soloTypedCompensationPlan
	if (e.kind == "create" && e.target.Kind != "atom") || (e.kind == "edge" && e.target.Kind != "relation") || e.revision != 1 {
		return zero, soloCompensationRecovery()
	}
	var before, after soloAtomImage
	var fields []string
	if err := s.soloTypedImages(ctx, tx, owner, e, &before, &after, &fields); err != nil {
		return zero, err
	}
	if before.Present || !reflect.DeepEqual(before, soloAtomImage{}) || !after.Present || after.Atom.ID != e.target.ID || after.Atom.Revision != 1 {
		return zero, soloCompensationRecovery()
	}
	actualFields, err := soloAtomFields(before, after)
	if err != nil || !slices.Equal(actualFields, fields) {
		return zero, soloCompensationRecovery()
	}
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
	op := "write"
	if e.kind == "edge" {
		op = "relation_write"
	}
	write, err := resolve(owner.principal, &owner.selector, op, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	if _, ok := write.Permissions[e.target.ID]; !ok {
		return zero, domain.Fail("policy_rejected", "compensation target write authority unavailable")
	}
	object, ok := snapshot.Objects[e.target.ID]
	if !ok {
		return zero, soloCompensationRecovery()
	}
	p := erasureSeeds{snapshot: snapshot, objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	if err = p.atom(ctx, tx, domain.ErasureTarget{Kind: "atom", ID: e.target.ID, ExpectedRevision: object.Revision}); err != nil {
		return zero, domain.Fail("recovery_required", "creation history closure unavailable")
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return zero, domain.Fail("recovery_required", "creation dependent closure unavailable")
	}
	if err = p.validateAuthority(ctx); err != nil {
		return zero, err
	}
	resolve = p.snapshot.Resolve
	if owner.kind == "client" {
		resolve = p.snapshot.ResolveProjectOnly
	}
	read, err = resolve(owner.principal, &owner.selector, "get", time.Now().UTC())
	if err != nil {
		return zero, err
	}
	for id := range p.authority {
		if !episodePermitted(p.snapshot, read, p.snapshot.Objects[id]) {
			return zero, domain.Fail("policy_rejected", "dependency frontier read authority unavailable")
		}
	}
	frontier, _, err := p.closure()
	if err != nil {
		return zero, soloCompensationRecovery()
	}
	for _, subject := range frontier.Authorities {
		if err = erasureIdentityAvailable(ctx, tx, subject.Kind, subject.ID); err != nil {
			return zero, soloCompensationRecovery()
		}
	}
	// SQL membership hydration represents no tags as an empty slice; the
	// immutable creation event may represent it as null. Both mean no tags.
	original, err := soloCompensationEvent(ctx, tx, e.target.ID, 1)
	if len(original.atom.Tags) == 0 && len(after.Atom.Tags) == 0 {
		original.atom.Tags = after.Atom.Tags
	}
	if err != nil || original.kind != "created" || !soloCompensationSameAtom(original.atom, after.Atom) {
		return zero, domain.Fail("recovery_required", "creation canonical postimage unavailable")
	}
	var bound int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE id=? AND (id=? OR command_id=? OR EXISTS(SELECT 1 FROM memory_effect_outputs o WHERE o.receipt_id=? AND o.atom_id=events.atom_id AND o.revision=events.atom_revision) OR EXISTS(SELECT 1 FROM supersession_commands c WHERE c.principal=? AND c.command_id=? AND c.relation_event=events.id AND c.relation_id=events.atom_id) OR EXISTS(SELECT 1 FROM contradiction_commands c WHERE c.principal=? AND c.command_id=? AND c.relation_event=events.id AND c.relation_id=events.atom_id))`, original.id, e.origin, e.origin, e.origin, owner.principal, e.origin, owner.principal, e.origin).Scan(&bound)
	if err != nil || bound != 1 {
		return zero, soloCompensationRecovery()
	}
	current, err := s.readSoloAtomImage(ctx, tx, e.target.ID)
	if err != nil || !current.Present || current.Atom.Revision != object.Revision {
		return zero, soloCompensationRecovery()
	}
	// Preview artifacts are serialization of this exact effect, not a new
	// canonical use. Read authority was checked above, before this narrow filter.
	planning := map[erasureObjectKey]bool{}
	for _, item := range frontier.Objects {
		if item.Kind != "solo_payload" {
			continue
		}
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_previews p
		 JOIN solo_preview_effects x ON x.preview_id=p.preview_id
		 JOIN solo_commands c ON (c.command_id=p.command_id OR c.preview_id=p.preview_id)
		 WHERE x.session_id=? AND x.session_effect_ordinal=?
		 AND c.operation='withdraw.preview' AND c.core_id=? AND c.principal=?
		 AND c.binding_kind=? AND c.binding_id=? AND c.project_scope=?
		 AND (x.payload_id=? OR p.selector_payload_id=? OR p.witness_payload_id=?
		 OR EXISTS(SELECT 1 FROM solo_preview_effects z WHERE z.preview_id=p.preview_id AND z.session_id=x.session_id AND z.payload_id=?)
         OR EXISTS(SELECT 1 FROM solo_preview_seals z WHERE z.preview_id=p.preview_id AND z.coverage_payload_id=?)
		 OR EXISTS(SELECT 1 FROM solo_command_steps z WHERE z.command_id=c.command_id AND z.result_payload_id=?))`,
			owner.id, e.ordinal, s.identity, owner.principal, owner.kind, owner.binding, owner.selector.CurrentProject,
			item.ID, item.ID, item.ID, item.ID, item.ID, item.ID).Scan(&count)
		if err != nil {
			return zero, err
		}
		if count > 0 {
			planning[item.erasureObjectKey] = true
		}
	}
	frontier.Objects = slices.DeleteFunc(frontier.Objects, func(o erasureObject) bool { return planning[o.erasureObjectKey] })
	frontier.Edges = slices.DeleteFunc(frontier.Edges, func(edge erasureEdge) bool { return planning[edge.From] || planning[edge.To] })
	frontier.Authorities = slices.DeleteFunc(frontier.Authorities, func(a erasureAuthority) bool { return planning[a.erasureObjectKey] })
	if len(planning) > 0 {
		// Payload sources are authority contributors, not necessarily copy
		// objects. Recompile without the exact trusted serialization copies so
		// that a source needed only by a sibling preview does not pollute this
		// effect's frontier. Shared sources required by retained copies survive.
		canonical := erasureSeeds{snapshot: p.snapshot, objects: map[erasureObjectKey]erasureObject{},
			edges: map[erasureEdge]bool{}, authority: map[string]bool{}, skipSoloPayload: planning}
		if err = canonical.atom(ctx, tx, domain.ErasureTarget{Kind: "atom", ID: e.target.ID, ExpectedRevision: object.Revision}); err != nil {
			return zero, soloCompensationRecovery()
		}
		if err = canonical.operationalCopies(ctx, tx); err != nil {
			return zero, err
		}
		if err = canonical.validateAuthority(ctx); err != nil {
			return zero, err
		}
		retained, _, err := canonical.closure()
		if err != nil || !reflect.DeepEqual(retained.Objects, frontier.Objects) || !reflect.DeepEqual(retained.Edges, frontier.Edges) {
			return zero, soloCompensationRecovery()
		}
		frontier.Authorities = retained.Authorities
	}
	disposition := "apply"
	// Retained history, including an equal-value write, is independent use. Never
	// cascade creation withdrawal through that work or through derived outputs.
	for _, item := range frontier.Objects {
		own := item.Kind == "atom" && item.ID == e.target.ID && item.Revision == 1 || item.Kind == "atom_event" && item.ID == original.id
		if item.Revision == 1 && item.ID == e.target.ID && (item.Kind == "supersession_command" || item.Kind == "contradiction_command" || item.Kind == "history_record" || item.Kind == "history_capture") {
			kind := item.Kind
			if kind == "history_record" || kind == "history_capture" {
				kind = "supersession_command"
			}
			binding, err := erasureCommandMetadata(ctx, tx, kind, item.ID)
			if err != nil {
				return zero, soloCompensationRecovery()
			}
			// This is a retained copy of the exact original act, not later use.
			// The frontier construction has already validated command/history seals.
			own = binding.Principal == owner.principal && binding.Command == e.origin && binding.Relation == e.target.ID && binding.RelationEvent == original.id
		}
		if item.Kind == "solo_payload" {
			err = tx.QueryRowContext(ctx, `SELECT count(*) FROM solo_session_admissions a WHERE a.session_id=? AND a.origin_kind=? AND a.origin_id=? AND (a.origin_payload_id=? OR EXISTS(SELECT 1 FROM solo_session_consumer_receipts r WHERE r.admission_id=a.admission_id AND r.result_payload_id=?) OR EXISTS(SELECT 1 FROM solo_session_effects x WHERE x.admission_id=a.admission_id AND ? IN(x.exact_fields_payload_id,x.before_payload_id,x.after_payload_id)))`, owner.id, e.originKind, e.origin, item.ID, item.ID, item.ID).Scan(&bound)
			if err != nil {
				return zero, err
			}
			own = bound == 1
		}
		if !own {
			disposition = "preserve"
		}
	}
	inverse := soloTypedInverse{Kind: e.kind, Target: e.target, ExpectedHead: current.Atom.Revision, Atom: &current}
	if e.kind == "edge" {
		// Endpoint revision fences are retained in the original full source closure.
		// Never authorize a graph inverse from today's membership alone.
		for _, endpoint := range after.Object.Guard.Endpoints {
			var highest int64
			for _, source := range e.sources {
				var id string
				if tx.QueryRowContext(ctx, `SELECT coalesce(target_id,'') FROM solo_targets WHERE target_ref_id=? AND target_kind='atom'`, source.TargetRefID).Scan(&id) == nil && id == endpoint && source.Revision > highest {
					highest = source.Revision
				}
			}
			obj, present := snapshot.Objects[endpoint]
			if highest == 0 || !present {
				return zero, soloCompensationRecovery()
			}
			if obj.Revision != highest {
				disposition = "conflict"
			}
		}
	}
	return soloTypedCompensationPlan{current.Atom.Revision, disposition, inverse, e.sources, frontier}, nil
}

type soloStateFrontier struct {
	Cursor                 int64  `json:"cursor"`
	Horizon                int64  `json:"horizon"`
	TailDigest             string `json:"tail_digest"`
	Before, After, Current soloStateImage
}

func (s *Store) soloTypedState(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, e soloTypedEffect) (soloTypedCompensationPlan, error) {
	return s.soloTypedStateThrough(ctx, tx, owner, e, 0)
}

// through re-proves an already processed prefix without changing the current
// target/projection checks. Zero selects the full current processed suffix.
func (s *Store) soloTypedStateThrough(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, e soloTypedEffect, through int64) (soloTypedCompensationPlan, error) {
	ctx = withSoloStateReadAuthority(ctx, s, tx, owner, nil)
	var zero soloTypedCompensationPlan
	if e.target.Kind != "state" || e.originKind != "intake" || e.target.ProjectScope != owner.selector.CurrentProject {
		return zero, soloCompensationRecovery()
	}
	var before, after soloStateImage
	var fields []string
	if err := s.soloTypedImages(ctx, tx, owner, e, &before, &after, &fields); err != nil {
		return zero, err
	}
	expected := []string{"revision", "status", "detail", "source_sequence", "updated_at"}
	if !slices.Equal(fields, expected) || !after.Present || after.Revision != e.revision || after.Revision != before.Revision+1 || (!before.Present && (before.Status != "" || before.Detail != "" || before.Revision < 0 || (before.Revision == 0 && !reflect.DeepEqual(before, soloStateImage{})) || (before.Revision > 0 && (before.Sequence <= 0 || before.UpdatedAt <= 0)))) {
		return zero, soloCompensationRecovery()
	}
	cursor, horizon, err := stateCheckpoint(ctx, tx)
	if err != nil || cursor < horizon || cursor-horizon > stateRetentionEvents || after.Sequence > cursor || after.Sequence <= horizon {
		return zero, soloCompensationRecovery()
	}
	if through != 0 {
		if through < after.Sequence || through > cursor || through <= horizon {
			return zero, soloCompensationRecovery()
		}
		cursor = through
	}
	// A complete processed suffix binds every intent, including rejected intents;
	// missing outbox/effect metadata cannot masquerade as an independent gap.
	views, err := stateRetentionLoad(ctx, tx, horizon, e.target.ProjectScope)
	if err != nil {
		return zero, soloCompensationRecovery()
	}
	key := stateKey{e.target.ProjectScope, e.target.StateKind, e.target.EntityID}
	selected := views[key]
	rows, err := tx.QueryContext(ctx, `SELECT i.rowid,i.receipt_id,i.event_type,i.fingerprint,i.observed_at,o.delivered_at,x.outcome,x.project_scope,x.kind,x.entity_id,x.revision,x.fingerprint FROM intake_events i LEFT JOIN intake_outbox o ON o.receipt_id=i.receipt_id AND o.consumer='state' LEFT JOIN state_effects x ON x.sequence=i.rowid WHERE i.rowid>? AND i.rowid<=? ORDER BY i.rowid`, horizon, cursor)
	if err != nil {
		return zero, err
	}
	tail := []any{}
	next := horizon + 1
	valid := true
	for rows.Next() {
		var seq, at int64
		var receipt, kind, fingerprint string
		var delivered, rev sql.NullInt64
		var outcome, project, stateKind, entity, effectHash sql.NullString
		if rows.Scan(&seq, &receipt, &kind, &fingerprint, &at, &delivered, &outcome, &project, &stateKind, &entity, &rev, &effectHash) != nil {
			valid = false
			break
		}
		stateEvent := kind == "state.change/1" || kind == "state.compensation/1"
		if seq != next || !delivered.Valid || (stateEvent && (!outcome.Valid || !project.Valid || !stateKind.Valid || !entity.Valid || !rev.Valid || !effectHash.Valid || effectHash.String != fingerprint)) || (!stateEvent && outcome.Valid) {
			valid = false
			break
		}
		if stateEvent {
			var markerPrincipal string
			var markerEpoch int64
			if tx.QueryRowContext(ctx, `SELECT principal,policy_epoch FROM state_authority WHERE receipt_id=? AND fingerprint=? AND project_scope=?`, receipt, fingerprint, project.String).Scan(&markerPrincipal, &markerEpoch) != nil || markerEpoch <= 0 || markerPrincipal == "" || !slices.Contains([]string{"accepted", "unauthorized", "stale", "conflict", "out_of_order"}, outcome.String) {
				valid = false
				break
			}
			tail = append(tail, []any{"authority", receipt, markerPrincipal, markerEpoch})
			if project.String == key.project && stateKind.String == key.kind && entity.String == key.id {
				if erasureIdentityAvailable(ctx, tx, "evidence", receipt) != nil || erasureIdentityAvailable(ctx, tx, "state_effect", receipt) != nil {
					valid = false
					break
				}
				if kind == "state.compensation/1" {
					if soloStateCompensationReadPreflight(ctx, tx, receipt) != nil {
						valid = false
						break
					}
				}
				var body []byte
				if tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=?`, seq).Scan(&body) != nil {
					valid = false
					break
				}
				parsed, parseErr := intake.Parse(body)
				if parseErr != nil || parsed.Fingerprint != fingerprint || parsed.ProjectScope() != project.String {
					valid = false
					break
				}
				if kind == "state.compensation/1" {
					proved, proofErr := soloStateCompensationReplay(ctx, tx, parsed, receipt, seq, at, &selected)
					if proofErr != nil || outcome.String != "accepted" || proved.ProjectScope != key.project || proved.Kind != key.kind || proved.EntityID != key.id || proved.Revision != rev.Int64 {
						valid = false
						break
					}
					selected = proved
				} else {
					change, changeErr := intake.StatePayload(parsed)
					if changeErr != nil || change.Kind != stateKind.String || change.EntityID != entity.String || change.Revision != rev.Int64 {
						valid = false
						break
					}
					if outcome.String == "accepted" {
						if stateOutcome(change, selected) != "accepted" {
							valid = false
							break
						}
						selected = StateView{Availability: "current", ProjectScope: key.project, Kind: key.kind, EntityID: key.id, Revision: change.Revision, Status: change.Status, Detail: change.Detail, SourceSequence: seq, ObservedAt: time.UnixMicro(at).UTC()}
					}
				}
			}
		}
		next++
		tail = append(tail, []any{seq, receipt, kind, fingerprint, at, delivered, outcome, project, stateKind, entity, rev, effectHash})
	}
	err = rows.Err()
	rows.Close()
	if err != nil || !valid || next != cursor+1 {
		return zero, soloCompensationRecovery()
	}
	var receipt, project, kind, entity, outcome string
	var revision int64
	if tx.QueryRowContext(ctx, `SELECT receipt_id,project_scope,kind,entity_id,revision,outcome FROM state_effects WHERE sequence=?`, after.Sequence).Scan(&receipt, &project, &kind, &entity, &revision, &outcome) != nil || receipt != e.origin || project != e.target.ProjectScope || kind != e.target.StateKind || entity != e.target.EntityID || revision != after.Revision || outcome != "accepted" {
		return zero, soloCompensationRecovery()
	}
	// readStateView validates the exact retained checkpoint body and selected
	// replay tail, then compares it with the live canonical projection.
	view, err := readStateView(ctx, tx, project, kind, entity, 0, time.Now().UTC(), func() error { return ctx.Err() })
	if err != nil || (view.Availability != "current" && view.Availability != "absent") {
		return zero, soloCompensationRecovery()
	}
	current := soloStateImage{Present: view.Availability != "absent", Revision: view.Revision, Status: view.Status, Detail: view.Detail, Sequence: view.SourceSequence, UpdatedAt: view.ObservedAt.UnixMicro()}
	if selected.Revision != current.Revision || selected.Status != current.Status || selected.Detail != current.Detail || selected.SourceSequence != current.Sequence || selected.ObservedAt.UnixMicro() != current.UpdatedAt {
		return zero, soloCompensationRecovery()
	}
	var actualUpdated int64
	if tx.QueryRowContext(ctx, `SELECT updated_at FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, project, kind, entity).Scan(&actualUpdated) != nil || actualUpdated != current.UpdatedAt {
		return zero, soloCompensationRecovery()
	}
	original, err := readStateView(ctx, tx, project, kind, entity, after.Sequence, time.Now().UTC(), func() error { return ctx.Err() })
	if err != nil || !reflect.DeepEqual(after, soloStateImage{Present: true, Revision: original.Revision, Status: original.Status, Detail: original.Detail, Sequence: original.SourceSequence, UpdatedAt: original.ObservedAt.UnixMicro()}) {
		return zero, soloCompensationRecovery()
	}
	if before.Present || before.Revision > 0 {
		previous, err := readStateView(ctx, tx, project, kind, entity, after.Sequence-1, time.Now().UTC(), func() error { return ctx.Err() })
		if err != nil || (!before.Present && previous.Availability != "absent") || (before.Present && previous.Availability != "current") || !reflect.DeepEqual(before, soloStateImage{Present: previous.Availability != "absent", Revision: previous.Revision, Status: previous.Status, Detail: previous.Detail, Sequence: previous.SourceSequence, UpdatedAt: previous.ObservedAt.UnixMicro()}) {
			return zero, soloCompensationRecovery()
		}
	} else {
		var earlier int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<?`, project, kind, entity, after.Sequence).Scan(&earlier) != nil || earlier != 0 {
			return zero, soloCompensationRecovery()
		}
	}
	disposition := "apply"
	if !reflect.DeepEqual(current, after) {
		disposition = "conflict"
	}
	raw, _ := json.Marshal(tail)
	frontier := soloStateFrontier{Cursor: cursor, Horizon: horizon, TailDigest: soloDigest(raw), Before: before, After: after, Current: current}
	inverse := soloTypedInverse{Kind: "state", Target: e.target, ExpectedHead: current.Revision, State: &before}
	return soloTypedCompensationPlan{current.Revision, disposition, inverse, e.sources, frontier}, nil
}
