package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var selectionEventClockSeam func() time.Time
var selectionEventFaultSeam func(string) error

func selectionEventNow() time.Time {
	if selectionEventClockSeam != nil {
		return selectionEventClockSeam().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}
func selectionEventFault(phase string) error {
	if selectionEventFaultSeam != nil {
		return selectionEventFaultSeam(phase)
	}
	return nil
}

type selectionEventMetadata struct {
	EvidenceID      string `json:"evidence_id"`
	EvidenceVersion int    `json:"evidence_version"`
	TrustedSource   string `json:"trusted_source"`
	ClaimedActor    string `json:"claimed_actor"`
	StatementKind   string `json:"statement_kind"`
	Memberships     string `json:"memberships"`
	Occurred        int64  `json:"occurred_at"`
	Observed        int64  `json:"observed_at"`
	Valid           *int64 `json:"valid_at"`
	Privacy         string `json:"privacy_class"`
	Retention       string `json:"retention_class"`
}

func selectionEventTime(n int64) bool {
	return n >= -62135596800000000 && n <= 253402300799999999 && n != -62135596800000000
}

// Canonical re-encoding rejects duplicate/unknown keys and substituted types.
func selectionEventDecode(raw string, target any) error {
	d := json.NewDecoder(bytes.NewBufferString(raw))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(&struct{}{}) != io.EOF {
		return knowledgeNotFound()
	}
	b, err := json.Marshal(target)
	if err != nil || string(b) != raw {
		return knowledgeNotFound()
	}
	return nil
}

func (m selectionEventMetadata) validate() error {
	if domain.ValidateID(m.EvidenceID) != nil || m.EvidenceVersion != 1 || !ValidIntakeNamespace(m.TrustedSource) || len(m.ClaimedActor) > 2048 ||
		!slices.Contains([]string{"unknown", "observation", "proposal", "decision", "hypothesis", "correction"}, m.StatementKind) ||
		!selectionEventTime(m.Occurred) || !selectionEventTime(m.Observed) || m.Valid != nil && !selectionEventTime(*m.Valid) || m.Privacy != "private" || m.Retention != "retained" {
		return knowledgeNotFound()
	}
	var actor intake.Actor
	if selectionEventDecode(m.ClaimedActor, &actor) != nil || !slices.Contains([]string{"user", "agent", "service", "unknown"}, actor.Kind) ||
		!selectionEventActorID(actor.ID) || actor.Authority != "asserted" {
		return knowledgeNotFound()
	}
	_, err := knowledgeScopes(m.Memberships)
	return err
}

// Match the admitted single-line intake.Actor ID language; it is a claim and
// must not acquire the narrower identity/grant token semantics of Text.
func selectionEventActorID(id string) bool {
	if len(id) < 1 || len(id) > 256 || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
		return false
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 || r >= 0xe0000 && r <= 0xe007f {
			return false
		}
	}
	return true
}

func loadSelectionEventMetadata(ctx context.Context, tx *sql.Tx, id string) (selectionEventMetadata, error) {
	m := selectionEventMetadata{EvidenceID: id}
	err := tx.QueryRowContext(ctx, `SELECT e.evidence_version,e.trusted_source,e.claimed_actor,e.statement_kind,e.memberships,e.occurred_at,e.observed_at,e.valid_at,e.privacy_class,e.retention_class
	 FROM evidence_records e JOIN intake_events i ON i.receipt_id=e.evidence_id AND i.source_namespace=e.trusted_source AND i.scopes=e.memberships AND i.occurred_at=e.occurred_at AND i.observed_at=e.observed_at WHERE e.evidence_id=?`, id).
		Scan(&m.EvidenceVersion, &m.TrustedSource, &m.ClaimedActor, &m.StatementKind, &m.Memberships, &m.Occurred, &m.Observed, &m.Valid, &m.Privacy, &m.Retention)
	if current := supersessionContextCurrent(ctx); current != nil {
		return m, current
	}
	if err != nil {
		return m, knowledgeNotFound()
	}
	return m, m.validate()
}

type selectionEventRow struct {
	EvidenceID       string `json:"evidence_id"`
	EvidenceVersion  int    `json:"evidence_version"`
	Actor            string `json:"actor"`
	CommandID        string `json:"command_id"`
	Fingerprint      string `json:"fingerprint"`
	OutputID         string `json:"output_id"`
	SelectionBinding string `json:"selection_binding_hash"`
	Event            string `json:"event_metadata"`
	EventHash        string `json:"event_metadata_hash"`
	SourceRefs       string `json:"source_refs"`
	RefsHash         string `json:"refs_hash"`
	Recorded         int64  `json:"recorded_at"`
	BindingHash      string `json:"-"`
}

const selectionEventColumns = `evidence_id,evidence_version,actor,command_id,fingerprint,output_id,selection_binding_hash,event_metadata,event_metadata_hash,source_refs,refs_hash,recorded_at,binding_hash`

func (r selectionEventRow) binding() string {
	b, _ := json.Marshal(struct {
		Capability   string            `json:"capability"`
		Version      int               `json:"version"`
		Association  string            `json:"association"`
		Independence string            `json:"independence"`
		Row          selectionEventRow `json:"row"`
	}{"selection-event-association/v1", 1, "retelling", "unknown", r})
	return knowledgeHash(b)
}
func (r selectionEventRow) validate() ([]domain.KnowledgeEvidenceReference, error) {
	_, err := domain.NormalizeSelectionEvent(domain.SelectionEvent{Version: 1, CommandID: r.CommandID, EvidenceID: r.EvidenceID, EvidenceVersion: r.EvidenceVersion, OutputID: r.OutputID})
	if err != nil || !scopepolicy.Text(r.Actor) || len(r.Actor) > 256 || !selectionEventTime(r.Recorded) || len(r.Event) > domain.MaxSelectionEventMetadata ||
		!selectionHash(r.Fingerprint) || !selectionHash(r.SelectionBinding) || !selectionHash(r.EventHash) || !selectionHash(r.RefsHash) || !selectionHash(r.BindingHash) ||
		knowledgeHash([]byte(r.Event)) != r.EventHash || knowledgeHash([]byte(r.SourceRefs)) != r.RefsHash || r.binding() != r.BindingHash {
		return nil, knowledgeNotFound()
	}
	var m selectionEventMetadata
	if selectionEventDecode(r.Event, &m) != nil || m.validate() != nil || m.EvidenceID != r.EvidenceID || m.EvidenceVersion != r.EvidenceVersion || r.Recorded < m.Observed {
		return nil, knowledgeNotFound()
	}
	return selectionReferences(r.SourceRefs)
}

func selectionEventLoad(ctx context.Context, tx *sql.Tx, predicate string, args ...any) (selectionEventRow, bool, error) {
	var r selectionEventRow
	err := tx.QueryRowContext(ctx, "SELECT "+selectionEventColumns+" FROM selection_events WHERE "+predicate, args...).Scan(&r.EvidenceID, &r.EvidenceVersion, &r.Actor, &r.CommandID, &r.Fingerprint, &r.OutputID, &r.SelectionBinding, &r.Event, &r.EventHash, &r.SourceRefs, &r.RefsHash, &r.Recorded, &r.BindingHash)
	if current := supersessionContextCurrent(ctx); current != nil {
		return r, false, current
	}
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

func selectionEventRoots(ctx context.Context, tx *sql.Tx, r selectionEventRow, refs []domain.KnowledgeEvidenceReference) error {
	want := map[string]bool{}
	for _, ref := range refs {
		if ref.EvidenceID == r.EvidenceID {
			return knowledgeNotFound()
		}
		want[ref.EvidenceID] = true
	}
	rows, err := tx.QueryContext(ctx, "SELECT root_evidence_id,root_version FROM selection_event_roots WHERE event_evidence_id=? ORDER BY root_evidence_id LIMIT 17", r.EvidenceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id string
		var version int
		if err = rows.Scan(&id, &version); err != nil {
			return err
		}
		if !want[id] || version != 1 {
			return knowledgeNotFound()
		}
		delete(want, id)
		count++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(want) != 0 || count < 1 || count > 16 {
		return knowledgeNotFound()
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return err
	}
	var recursive bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM selection_event_roots WHERE root_evidence_id=?1)
	 OR EXISTS(SELECT 1 FROM selection_event_roots r JOIN selection_events e ON e.evidence_id=r.root_evidence_id WHERE r.event_evidence_id=?1)`, r.EvidenceID).Scan(&recursive)
	if err != nil {
		return err
	}
	if recursive {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

// One collector retains every decision/timer, also while proving an existing
// conflicting association. A later decision cannot renew an earlier lease.
type selectionEventAccess struct {
	ctx     context.Context
	access  knowledgeAccess
	cancels []context.CancelFunc
}

func (a *selectionEventAccess) close() {
	for _, cancel := range a.cancels {
		cancel()
	}
}
func (a *selectionEventAccess) merge(tx *sql.Tx, issued knowledgeAccess) error {
	invalidationMergeAccess(&a.access, issued)
	// An earlier native timer already bounds this decision. Equality still
	// installs a timer so a lagging parent Err cannot extend the lease.
	if deadline, ok := a.ctx.Deadline(); !ok || !deadline.Before(a.access.expires) {
		work, cancel := context.WithDeadline(a.ctx, a.access.expires)
		a.ctx = work
		a.cancels = append(a.cancels, cancel)
	}
	return invalidationAccessCurrent(a.ctx, tx, a.access)
}
func (s *Store) selectionEventProof(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, event, output string, eventWrite bool) (selectionEventMetadata, selectionRow, knowledgeMetadata, error) {
	var ev selectionEventMetadata
	var row selectionRow
	var m knowledgeMetadata
	check := func() error { return invalidationAccessCurrent(a.ctx, tx, a.access) }
	if err := check(); err != nil {
		return ev, row, m, err
	}
	ev, err := loadSelectionEventMetadata(a.ctx, tx, event)
	if err != nil {
		return ev, row, m, err
	}
	ops := []string{"get"}
	if eventWrite {
		ops = append(ops, "write")
	}
	for _, op := range ops {
		if err = check(); err != nil {
			return ev, row, m, err
		}
		issued, e := s.knowledgeAuthority(a.ctx, tx, actor, selector, knowledgeMetadata{id: event, members: ev.Memberships}, op, false)
		if e != nil {
			return ev, row, m, e
		}
		if err = a.merge(tx, issued); err != nil {
			return ev, row, m, err
		}
	}
	row, err = selectionLineageLoad(a.ctx, tx, output)
	if err != nil {
		return ev, row, m, err
	}
	refs, err := row.validate()
	if err != nil {
		return ev, row, m, err
	}
	if err = check(); err != nil {
		return ev, row, m, err
	}
	m, err = loadKnowledgeMetadata(a.ctx, tx, row.KnowledgeID, row.Revision)
	if err != nil {
		return ev, row, m, err
	}
	if !selectionCoreBinding(row, m, refs) {
		return ev, row, m, knowledgeNotFound()
	}
	for _, id := range []string{m.id, output} {
		if err = check(); err != nil {
			return ev, row, m, err
		}
		object := m
		object.id = id
		issued, e := s.knowledgeAuthority(a.ctx, tx, actor, selector, object, "get", false)
		if e != nil {
			return ev, row, m, e
		}
		if err = a.merge(tx, issued); err != nil {
			return ev, row, m, err
		}
	}
	for _, info := range m.sources {
		if err = check(); err != nil {
			return ev, row, m, err
		}
		_, issued, e := s.invalidationSourceAccess(a.ctx, tx, actor, selector, info.ref)
		if e != nil {
			return ev, row, m, e
		}
		if err = a.merge(tx, issued); err != nil {
			return ev, row, m, err
		}
	}
	return ev, row, m, check()
}

func (r selectionEventRow) receipt(refs []domain.KnowledgeEvidenceReference) (domain.SelectionEventReceipt, error) {
	var zero domain.SelectionEventReceipt
	lineage, err := selectionLineageResponse([]domain.KnowledgeSelectionReceipt{{OutputID: r.OutputID, Sources: refs}})
	if err != nil {
		return zero, err
	}
	out := domain.SelectionEventReceipt{Version: 1, Actor: r.Actor, CommandID: r.CommandID, EvidenceID: r.EvidenceID, EvidenceVersion: 1, OutputID: r.OutputID, Association: "retelling", Independence: "unknown", Sources: refs, Roots: lineage.Roots, RecordedAt: time.UnixMicro(r.Recorded).UTC()}
	raw, err := json.Marshal(out)
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, knowledgeSaturated()
	}
	return out, nil
}

func (s *Store) AssociateSelectionEvent(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.SelectionEvent, admit scopepolicy.Admission) (_ domain.SelectionEventReceipt, retErr error) {
	var zero domain.SelectionEventReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete event association admission is required")
	}
	request, err := domain.NormalizeSelectionEvent(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "associate_selection_event", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	a := selectionEventAccess{ctx: ctx}
	defer a.close()
	defer func() {
		retErr = knowledgeFailure(parent, ctx, a.access.expires, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	ev, selection, m, err := s.selectionEventProof(&a, tx.tx, actor, selector, request.EvidenceID, request.OutputID, true)
	if err != nil {
		return zero, err
	}
	metadata := []knowledgeMetadata{m}
	r, found, err := selectionEventLoad(a.ctx, tx.tx, "actor=? AND command_id=?", actor, request.CommandID)
	if err != nil {
		return zero, err
	}
	if !found {
		r, found, err = selectionEventLoad(a.ctx, tx.tx, "evidence_id=?", request.EvidenceID)
		if err != nil {
			return zero, err
		}
	}
	if found {
		refs, e := r.validate()
		if e != nil {
			return zero, e
		}
		oldEvent, oldSelection, oldM, e := s.selectionEventProof(&a, tx.tx, actor, selector, r.EvidenceID, r.OutputID, true)
		if e != nil {
			return zero, e
		}
		oldRaw, _ := json.Marshal(oldEvent)
		if r.Event != string(oldRaw) || r.SelectionBinding != oldSelection.BindingHash || r.SourceRefs != oldSelection.SourceRefs || oldEvent.Observed < oldSelection.Recorded {
			return zero, knowledgeNotFound()
		}
		if err = selectionEventRoots(a.ctx, tx.tx, r, refs); err != nil {
			return zero, err
		}
		work, e := tx.arm(a.access.expires)
		if e != nil {
			return zero, e
		}
		if e = a.access.current(work, tx.tx, tx); e != nil {
			return zero, e
		}
		if r.Actor != actor || r.CommandID != request.CommandID || r.Fingerprint != fingerprint {
			return zero, domain.Fail("conflict", "event association command changed")
		}
		metadata = append(metadata, oldM)
		for _, item := range metadata {
			if err = knowledgeRecheckHeads(work, tx.tx, item); err != nil {
				return zero, err
			}
		}
		out, e := r.receipt(refs)
		if e != nil {
			return zero, e
		}
		if err = tx.close(); err != nil {
			return zero, err
		}
		if err = a.access.current(tx.parent, s.db, tx); err != nil {
			return zero, err
		}
		return out, nil
	}
	work, err := tx.arm(a.access.expires)
	if err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if ev.Observed < selection.Recorded {
		return zero, domain.Fail("conflict", "event predates selection")
	}
	var blocked bool
	err = tx.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM selection_event_roots WHERE root_evidence_id=?1)
	 OR EXISTS(SELECT 1 FROM json_each(?2) j WHERE json_extract(j.value,'$.evidence_id')=?1 OR EXISTS(SELECT 1 FROM selection_events WHERE evidence_id=json_extract(j.value,'$.evidence_id')))
	 OR EXISTS(SELECT 1 FROM evidence_assessments WHERE evidence_id=?1)
	 OR EXISTS(SELECT 1 FROM evidence_assessment_basis WHERE root_evidence_id=?1)`, request.EvidenceID, selection.SourceRefs).Scan(&blocked)
	if err != nil {
		return zero, tx.contextError(err)
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if blocked {
		return zero, knowledgeNotFound()
	}
	var own, all int
	err = tx.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM selection_events WHERE actor=?),(SELECT count(*) FROM selection_events)`, actor).Scan(&own, &all)
	if err != nil {
		return zero, tx.contextError(err)
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if own >= domain.MaxSelectionEventsPerActor || all >= domain.MaxSelectionEventsPerStore {
		return zero, knowledgeSaturated()
	}
	now := selectionEventNow()
	if !selectionEventTime(now.UnixMicro()) || now.UnixMicro() < ev.Observed {
		return zero, knowledgeSaturated()
	}
	encoded, err := json.Marshal(ev)
	if err != nil || len(encoded) > domain.MaxSelectionEventMetadata {
		return zero, knowledgeSaturated()
	}
	r = selectionEventRow{EvidenceID: request.EvidenceID, EvidenceVersion: 1, Actor: actor, CommandID: request.CommandID, Fingerprint: fingerprint, OutputID: request.OutputID, SelectionBinding: selection.BindingHash, Event: string(encoded), EventHash: knowledgeHash(encoded), SourceRefs: selection.SourceRefs, RefsHash: selection.RefsHash, Recorded: now.UnixMicro()}
	r.BindingHash = r.binding()
	refs, err := r.validate()
	if err != nil {
		return zero, err
	}
	out, err := r.receipt(refs)
	if err != nil {
		return zero, err
	}
	raw, err := json.Marshal(struct {
		Capability  string                       `json:"capability"`
		Intent      json.RawMessage              `json:"intent"`
		Receipt     domain.SelectionEventReceipt `json:"receipt"`
		Metadata    selectionEventRow            `json:"metadata"`
		BindingHash string                       `json:"binding_hash"`
	}{"selection-event-association/v1", intent, out, r, r.BindingHash})
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, knowledgeSaturated()
	}
	for _, input := range []json.RawMessage{intent, raw} {
		if err = admitAuthorization(work, admit, input); err != nil {
			return zero, tx.contextError(err)
		}
		if err = a.access.current(work, tx.tx, tx); err != nil {
			return zero, err
		}
	}
	if err = knowledgeRecheckHeads(work, tx.tx, m); err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	_, err = tx.tx.ExecContext(work, "INSERT INTO selection_events ("+selectionEventColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", r.EvidenceID, r.EvidenceVersion, r.Actor, r.CommandID, r.Fingerprint, r.OutputID, r.SelectionBinding, r.Event, r.EventHash, r.SourceRefs, r.RefsHash, r.Recorded, r.BindingHash)
	if err != nil {
		return zero, tx.contextError(err)
	}
	if err = selectionEventRoots(work, tx.tx, r, refs); err != nil {
		return zero, err
	}
	if err = selectionEventFault("before_commit"); err != nil {
		return zero, err
	}
	if err = a.access.current(work, tx.tx, tx); err != nil {
		return zero, err
	}
	if err = tx.commit(); err != nil {
		return zero, err
	}
	if err = selectionEventFault("after_commit"); err != nil {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = a.access.current(tx.parent, s.db, tx); err != nil {
		return zero, err
	}
	return out, nil
}
