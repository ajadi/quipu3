package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Images include disclosure and dependency metadata as well as canonical content.
// Absence is explicit; a missing atom never acquires a fabricated revision zero.
type soloAtomImage struct {
	Present bool               `json:"present"`
	Atom    domain.Atom        `json:"atom"`
	Object  scopepolicy.Object `json:"object"`
	// Captured metadata before later mutations; excluded from payload encoding.
	authority []scopepolicy.Object
}

type soloMemoryApply struct {
	id, session, core, principal, project, work string
	epoch, admitted                             int64
	before                                      map[string]soloAtomImage
}

// Attribution is supplied only by an enrollment verified in the caller's TX.
// Fence rechecks the original authority after every admission callback.
type soloApplyContext struct {
	AdmissionID, SessionID, Core, Principal, Project, WorkDigest string
	OriginKind, OriginID, Consumer                               string
	Epoch, OriginRevision                                        int64
	Admission                                                    scopepolicy.Admission
	Fence                                                        func() error
}

func (m *soloMemoryApply) context(s *Store, ctx context.Context, tx *sql.Tx, w *memoryWork) soloApplyContext {
	return soloApplyContext{AdmissionID: m.id, SessionID: m.session, Core: m.core, Principal: m.principal, Project: m.project, WorkDigest: m.work, OriginKind: "intake", OriginID: w.id, Consumer: "memory_policy", Epoch: m.epoch, OriginRevision: 1, Admission: w.admission, Fence: func() error { return s.soloMemoryAuthority(ctx, tx, w) }}
}

func (m soloApplyContext) admit(ctx context.Context, value any) error {
	if m.Fence == nil {
		return domain.Invalid("Solo effect requires an original authority fence")
	}
	if err := m.Fence(); err != nil {
		return err
	}
	if err := admitAuthorization(ctx, m.Admission, value); err != nil {
		return err
	}
	return m.Fence()
}

func (s *Store) readSoloAtomImage(ctx context.Context, tx *sql.Tx, id string) (soloAtomImage, error) {
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return soloAtomImage{}, err
	}
	object, present := snapshot.Objects[id]
	if !present {
		var exists bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atoms WHERE id=?)`, id).Scan(&exists); err != nil {
			return soloAtomImage{}, err
		}
		if exists {
			return soloAtomImage{}, domain.Fail("integrity_failure", "Solo atom authority metadata is unavailable")
		}
		return soloAtomImage{}, nil
	}
	objects, err := snapshot.GraphObjectBasis(id)
	if err != nil {
		return soloAtomImage{}, err
	}
	atom, err := contradictionAtom(ctx, tx, id)
	if err != nil {
		return soloAtomImage{}, err
	}
	if atom.Revision != object.Revision {
		return soloAtomImage{}, domain.Fail("integrity_failure", "Solo atom image revision differs")
	}
	return soloAtomImage{Present: true, Atom: atom, Object: object, authority: objects}, nil
}

// Original enrollment and client grant are checked before payload use and after
// every WritePolicy callback. Non-enrolled legacy work retains its behavior.
func (s *Store) soloMemoryAuthority(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	var session, principal, project, kind, binding, fingerprint, namespace, eventType string
	var observed int64
	err := tx.QueryRowContext(ctx, `SELECT a.session_id,s.principal,s.project_scope,s.binding_kind,s.binding_id,i.fingerprint,i.source_namespace,i.event_type,i.observed_at
	 FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id JOIN intake_events i ON i.receipt_id=a.origin_id
	 WHERE a.origin_kind='intake' AND a.origin_id=?`, w.id).Scan(&session, &principal, &project, &kind, &binding, &fingerprint, &namespace, &eventType, &observed)
	if errors.Is(err, sql.ErrNoRows) {
		if w.solo != nil {
			return domain.Fail("integrity_failure", "Solo enrollment disappeared")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if principal != w.principal || project != w.binding.CurrentProject {
		return domain.Fail("policy_rejected", "Solo memory processing identity differs")
	}
	origin := soloIntakeAdmission{id: session, principal: principal, kind: kind, binding: binding, selector: scopepolicy.Selector{CurrentProject: project}}
	receipt := intake.Receipt{ReceiptID: w.id, SourceNamespace: namespace, ObservedAt: time.UnixMicro(observed)}
	if err = origin.recoverEnrollment(ctx, tx, receipt, fingerprint, nil); err != nil {
		return err
	}
	if err = s.soloMemoryClientAuthority(ctx, tx, w, eventType, time.Now().UTC()); err != nil {
		return err
	}
	for _, operation := range []string{"get", "write"} {
		allowed, e := stateAuthority(ctx, tx, s, principal, project, operation, time.Now().UTC())
		if e != nil {
			return e
		}
		if !allowed {
			return domain.Fail("policy_rejected", "Solo memory current authority is unavailable")
		}
	}
	return authorizationContextError(ctx)
}

// The original grant is retained in process, never renewed. Only deltas from
// successful canonical writers in this transaction may move its epoch fence.
func (s *Store) soloMemoryClientAuthority(ctx context.Context, tx *sql.Tx, w *memoryWork, eventType string, now time.Time) error {
	var id, client, owner, project string
	var revision int64
	err := tx.QueryRowContext(ctx, `SELECT a.grant_id,a.grant_revision,s.binding_id,s.principal,s.project_scope FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id WHERE a.origin_kind='intake' AND a.origin_id=? AND s.binding_kind='client'`, w.id).Scan(&id, &revision, &client, &owner, &project)
	if errors.Is(err, sql.ErrNoRows) {
		if w.soloGrant != nil {
			return domain.Fail("integrity_failure", "Solo original client enrollment disappeared")
		}
		return nil
	}
	if err != nil {
		return err
	}
	g, err := loadClientGrant(ctx, tx, id)
	if err != nil {
		return err
	}
	if g.Revoked.Valid || g.Revision != revision || g.ClientID != client || g.Owner != owner || g.Project != project || now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
		return domain.Fail("policy_rejected", "Solo memory original client grant is unavailable")
	}
	if w.soloGrant != nil && !reflect.DeepEqual(g, *w.soloGrant) {
		return domain.Fail("policy_rejected", "Solo memory original client grant changed")
	}
	action := "intake"
	if eventType == "state.change/1" {
		action = "state"
	} else if eventType == "worker.result/1" {
		action = "result"
	}
	var actions []string
	if json.Unmarshal([]byte(g.Actions), &actions) != nil {
		return domain.Fail("policy_rejected", "Solo memory original client actions invalid")
	}
	for _, required := range []string{"operations", action} {
		if !slices.Contains(actions, required) {
			return domain.Fail("policy_rejected", "Solo memory original client action unavailable")
		}
		decision, policyRevision, err := s.clientScope(ctx, tx, owner, project, required, now)
		if err != nil {
			return err
		}
		if policyRevision != g.PolicyRevision || decision.Epoch != g.PolicyEpoch+w.soloEpochDelta || !now.Before(decision.ExpiresAt) {
			return domain.Fail("policy_rejected", "Solo memory original client policy changed or expired")
		}
	}
	if w.soloGrant == nil {
		w.soloGrant = &g
	}
	return nil
}

func (s *Store) soloMemoryAdmission(ctx context.Context, tx *sql.Tx, w *memoryWork) scopepolicy.Admission {
	return func(callbackCtx context.Context, raw json.RawMessage) error {
		if err := s.soloMemoryAuthority(ctx, tx, w); err != nil {
			return err
		}
		if err := admitAuthorization(callbackCtx, w.admission, raw); err != nil {
			return err
		}
		return s.soloMemoryAuthority(ctx, tx, w)
	}
}

// Keep the original Solo fence across canonical candidate hydration. The
// transaction is released before readCurrent acquires its own connection.
func (s *Store) readSoloMemoryCandidates(ctx context.Context, w *memoryWork, a *candidateDedupAccess, q domain.CandidateDedupQuery) (retrieval.CandidateDedupResult, error) {
	zero := retrieval.CandidateDedupResult{}
	ctx, cancel := a.bounded(ctx)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	fence := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		return s.soloMemoryAuthority(ctx, tx, w)
	}
	if err := fence(); err != nil {
		return zero, err
	}
	if err := a.current(ctx); err != nil {
		return zero, err
	}
	result, err := a.readCurrent(ctx, q)
	if err != nil {
		return zero, err
	}
	if err = fence(); err != nil {
		return zero, err
	}
	return result, nil
}

func soloApplyTarget(ctx context.Context, tx *sql.Tx, target domain.SoloTarget, admission scopepolicy.Admission) (string, error) {
	if err := target.Validate(); err != nil {
		return "", err
	}
	var ref string
	err := tx.QueryRowContext(ctx, `SELECT target_ref_id FROM solo_targets WHERE target_kind=? AND target_id=?`, target.Kind, target.ID).Scan(&ref)
	if err == nil {
		return ref, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	ref, err = newIntakeID()
	if err != nil {
		return "", err
	}
	if err = admitAuthorization(ctx, admission, map[string]any{"target_ref_id": ref, "target": target}); err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_targets(target_ref_id,target_kind,target_id) VALUES(?,?,?)`, ref, target.Kind, target.ID)
	return ref, err
}

func (s *Store) prepareSoloMemory(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	var m soloMemoryApply
	err := tx.QueryRowContext(ctx, `SELECT a.admission_id,a.session_id,s.core_id,s.principal,s.project_scope,a.policy_epoch,a.admitted_at,c.work_digest
	 FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id JOIN solo_session_consumers c ON c.admission_id=a.admission_id
	 WHERE a.origin_kind='intake' AND a.origin_id=? AND c.consumer='memory_policy' AND c.parent_consumer IS NULL`, w.id).
		Scan(&m.id, &m.session, &m.core, &m.principal, &m.project, &m.epoch, &m.admitted, &m.work)
	if errors.Is(err, sql.ErrNoRows) {
		var enrolled bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_admissions WHERE origin_kind='intake' AND origin_id=?)`, w.id).Scan(&enrolled); err != nil {
			return err
		}
		if enrolled {
			return domain.Fail("integrity_failure", "Solo memory consumer root is unavailable")
		}
		return nil
	}
	if err != nil {
		return err
	}
	m.before = map[string]soloAtomImage{}
	w.solo = &m
	var completed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer='memory_policy')`, m.id).Scan(&completed); err != nil {
		return err
	}
	if completed {
		return domain.Fail("integrity_failure", "Solo memory was completed before delivery")
	}
	ids := []string{}
	if w.extracted {
		ids = append(ids, w.effect.CandidateID)
	}
	for _, retained := range w.compared {
		ids = append(ids, retained.ID)
	}
	if w.extracted {
		graph, e := memorypolicy.ExtractEntities(w.candidate, w.config)
		if e != nil {
			return e
		}
		if graph != nil && graph.Proposal != nil {
			w.effect.Graph = graph
			for _, label := range []memorypolicy.EntityLabel{graph.Proposal.Subject, graph.Proposal.Object} {
				if binding := memoryEntityBinding(w, label); binding != nil {
					read, e := s.memoryGraphAccess(ctx, tx, w, "get")
					if e != nil {
						return e
					}
					if _, ok := read.decision.Permissions[binding.ID]; !ok || read.snapshot.Objects[binding.ID].Revision != binding.Revision {
						return domain.Fail("policy_rejected", "Solo entity source is unavailable")
					}
					ids = append(ids, binding.ID)
				} else {
					ids = append(ids, MemoryCandidateID("entity/v1", w.id+"\x00"+label.Kind+"\x00"+label.Label))
				}
			}
			ids = append(ids, MemoryCandidateID("entity-relation/v1", w.id))
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		image, e := s.readSoloAtomImage(ctx, tx, id)
		if e != nil {
			return e
		}
		m.before[id] = image
	}
	return s.soloMemoryAuthority(ctx, tx, w)
}

// Evidence maps to its actual assertion version, including correction receipts.
// Validate the whole continuous chain using the retained erasure authority proof.
func soloMemoryEvidence(ctx context.Context, tx *sql.Tx, id string) (string, int64, error) {
	var assertion string
	var version, current int64
	var chains int
	err := tx.QueryRowContext(ctx, `SELECT min(assertion_id),min(version),count(DISTINCT assertion_id) FROM assertion_versions WHERE evidence_id=?`, id).Scan(&assertion, &version, &chains)
	if err != nil || chains != 1 {
		return "", 0, domain.Fail("integrity_failure", "Solo evidence assertion binding is unavailable")
	}
	if err = tx.QueryRowContext(ctx, `SELECT current_version FROM assertions WHERE assertion_id=?`, assertion).Scan(&current); err != nil {
		return "", 0, err
	}
	p := &erasureSeeds{objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}, snapshot: scopepolicy.Snapshot{Objects: map[string]scopepolicy.Object{}}}
	if err = p.sourceFrom(ctx, tx, domain.ErasureTarget{Kind: "source", ID: assertion, ExpectedRevision: current}, version); err != nil {
		return "", 0, err
	}
	return assertion, version, nil
}

func (s *Store) completeSoloMemory(ctx context.Context, tx *sql.Tx, w *memoryWork, at time.Time) error {
	m := w.solo
	if m == nil {
		return nil
	}
	if at.UnixMicro() < m.admitted {
		return domain.Fail("integrity_failure", "Solo memory completion predates admission")
	}
	sources := []soloPayloadSource{}
	add := func(target domain.SoloTarget, revision int64, support bool) error {
		ref, e := soloApplyTarget(ctx, tx, target, scopepolicy.Admission(func(ctx context.Context, raw json.RawMessage) error { return m.context(s, ctx, tx, w).admit(ctx, raw) }))
		if e != nil {
			return e
		}
		sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: revision, Role: "privacy"})
		if support {
			sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: revision, Role: "support"})
		}
		return nil
	}
	evidence := []memorypolicy.Reference{{Kind: "evidence", ID: w.id, Version: 1}}
	evidence = append(evidence, w.effect.Sources...)
	for _, c := range w.compared {
		evidence = append(evidence, c.Sources...)
	}
	for _, ref := range evidence {
		if ref.Kind != "evidence" || ref.Version != 1 {
			return domain.Fail("integrity_failure", "Solo memory evidence reference differs")
		}
		id, version, e := soloMemoryEvidence(ctx, tx, ref.ID)
		if e != nil {
			return e
		}
		if e = add(domain.SoloTarget{Kind: "assertion", ID: id}, version, true); e != nil {
			return e
		}
	}
	ids := make([]string, 0, len(m.before)+1)
	for id, before := range m.before {
		ids = append(ids, id)
		if before.Present {
			kind := "atom"
			if before.Atom.Kind == "relationship" {
				kind = "relation"
			}
			if err := add(domain.SoloTarget{Kind: kind, ID: id}, before.Atom.Revision, true); err != nil {
				return err
			}
		}
	}
	if w.effect.RelationID != "" {
		ids = append(ids, w.effect.RelationID)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	after := map[string]soloAtomImage{}
	for _, id := range ids {
		image, e := s.readSoloAtomImage(ctx, tx, id)
		if e != nil {
			return e
		}
		after[id] = image
		if image.Present {
			kind := "atom"
			if image.Atom.Kind == "relationship" {
				kind = "relation"
			}
			if e = add(domain.SoloTarget{Kind: kind, ID: id}, image.Atom.Revision, false); e != nil {
				return e
			}
		}
	}
	// Close every retained image's dependency graph using exact metadata,
	// without loading contributor content. Before images can retain an older
	// revision of a participant that this transaction subsequently changed.
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	queue := []scopepolicy.Object{}
	for _, image := range m.before {
		if image.Present {
			queue = append(queue, image.Object)
		}
	}
	for _, image := range after {
		if image.Present {
			queue = append(queue, image.Object)
		}
	}
	seen := map[string]bool{}
	for i := 0; i < len(queue); i++ {
		object := queue[i]
		key := object.ID + ":" + fmt.Sprint(object.Revision)
		if seen[key] {
			continue
		}
		if len(seen) >= domain.ErasureMaxObjects {
			return domain.Fail("not_available", "Solo memory source closure exceeds bound")
		}
		seen[key] = true
		dependencies := slices.Clone(object.Guard.Sources)
		for _, id := range object.Guard.Endpoints {
			endpoint, ok := snapshot.Objects[id]
			if !ok {
				return domain.Fail("integrity_failure", "Solo endpoint authority is unavailable")
			}
			dependencies = append(dependencies, scopepolicy.Source{ID: id, Revision: endpoint.Revision, Role: "reference-only"})
		}
		for _, dependency := range dependencies {
			source, ok := snapshot.Objects[dependency.ID]
			if old, found := m.before[dependency.ID]; found && old.Present && old.Object.Revision == dependency.Revision {
				source, ok = old.Object, true
			}
			if !ok || source.Revision != dependency.Revision {
				return domain.Fail("integrity_failure", "Solo dependency revision is unavailable")
			}
			kind := "atom"
			if source.Guard.RelationType != "" {
				kind = "relation"
			}
			if err := add(domain.SoloTarget{Kind: kind, ID: source.ID}, source.Revision, dependency.Role != "reference-only"); err != nil {
				return err
			}
			queue = append(queue, source)
		}
	}
	if graph := w.effect.Graph; graph != nil {
		for _, reference := range graph.Sources {
			if reference.Kind == "evidence" {
				continue
			} // Already included above.
			source, ok := snapshot.Objects[reference.ID]
			if reference.Kind != "atom" || !ok || source.Revision != reference.Version {
				return domain.Fail("integrity_failure", "Solo graph source revision differs")
			}
			kind := "atom"
			if source.Guard.RelationType != "" {
				kind = "relation"
			}
			if err := add(domain.SoloTarget{Kind: kind, ID: source.ID}, reference.Version, true); err != nil {
				return err
			}
		}
	}
	slices.SortFunc(sources, compareSoloPayloadSource)
	sources = slices.Compact(sources)
	for _, id := range ids {
		before, final := m.before[id], after[id]
		comparisonBefore, comparisonFinal := before, final
		comparisonBefore.authority, comparisonFinal.authority = nil, nil
		if reflect.DeepEqual(comparisonBefore, comparisonFinal) {
			continue
		}
		if !final.Present {
			return domain.Fail("integrity_failure", "Solo memory target disappeared")
		}
		kind, effectKind := "atom", "field"
		if !before.Present {
			effectKind = "create"
		}
		if final.Atom.Kind == "relationship" {
			kind, effectKind = "relation", "edge"
		}
		ref, e := soloApplyTarget(ctx, tx, domain.SoloTarget{Kind: kind, ID: id}, w.admission)
		if e != nil {
			return e
		}
		fields, e := soloAtomFields(before, final)
		if e != nil {
			return e
		}
		if e = recordSoloApplyEffect(ctx, tx, m.context(s, ctx, tx, w), effectKind, ref, final.Atom.Revision, fields, before, final, sources, at); e != nil {
			return e
		}
	}
	return completeSoloApply(ctx, tx, m.context(s, ctx, tx, w), map[string]any{"receipt_id": w.id, "outcome": "applied", "effect": w.effect}, sources, at)
}

func recordSoloApplyEffect(ctx context.Context, tx *sql.Tx, m soloApplyContext, kind, ref string, revision int64, fields []string, before, after any, sources []soloPayloadSource, at time.Time) error {
	sources = slices.Clone(sources)
	slices.SortFunc(sources, compareSoloPayloadSource)
	sources = slices.Compact(sources)
	values := []any{fields, before, after}
	payloads := make([]soloPayload, 3)
	for i, value := range values {
		if i == 1 && kind == "create" {
			continue
		}
		p, e := newSoloSourcedPayload(m.Core, m.Principal, m.Project, m.Epoch, at.UnixMicro(), value, sources)
		if e != nil {
			return e
		}
		if e = m.admit(ctx, p); e != nil {
			return e
		}
		payloads[i] = p
	}
	var ordinal int64
	if e := tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal),0)+1 FROM solo_session_effects WHERE session_id=?`, m.SessionID).Scan(&ordinal); e != nil {
		return e
	}
	var beforeID, beforeDigest any
	if kind != "create" {
		beforeID, beforeDigest = payloads[1].ID, payloads[1].Digest
	}
	metadata := map[string]any{"session_id": m.SessionID, "ordinal": ordinal, "admission_id": m.AdmissionID, "consumer": m.Consumer, "effect_kind": kind, "target_ref_id": ref, "target_revision": revision, "origin_kind": m.OriginKind, "origin_id": m.OriginID, "origin_revision": m.OriginRevision, "exact_fields_payload_id": payloads[0].ID, "before_payload_id": beforeID, "after_payload_id": payloads[2].ID, "before_digest": beforeDigest, "after_digest": payloads[2].Digest}
	if e := m.admit(ctx, metadata); e != nil {
		return e
	}
	for _, p := range payloads {
		if p.ID != "" {
			if e := insertSoloPayload(ctx, tx, p); e != nil {
				return e
			}
		}
	}
	if _, e := tx.ExecContext(ctx, `INSERT INTO solo_session_effects(session_id,ordinal,admission_id,consumer,effect_kind,target_ref_id,target_revision,origin_kind,origin_id,origin_revision,exact_fields_payload_id,before_payload_id,after_payload_id,before_digest,after_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, m.SessionID, ordinal, m.AdmissionID, m.Consumer, kind, ref, revision, m.OriginKind, m.OriginID, m.OriginRevision, payloads[0].ID, beforeID, payloads[2].ID, beforeDigest, payloads[2].Digest); e != nil {
		return e
	}
	for i, value := range values {
		image, ok := value.(soloAtomImage)
		if !ok || !image.Present || payloads[i].ID == "" {
			continue
		}
		a, raw, e := makeSoloHistoricalAuthority(m.Core, "payload", payloads[i].ID, image.Atom.ID, image.Atom.Revision, image.authority)
		if e != nil {
			return e
		}
		if e = insertSoloHistoricalAuthority(ctx, tx, a, raw, func(v any) error { return m.admit(ctx, v) }); e != nil {
			return e
		}
	}
	for _, source := range sources {
		if _, e := tx.ExecContext(ctx, `INSERT INTO solo_effect_sources(session_id,ordinal,target_ref_id,revision,role) VALUES(?,?,?,?,?)`, m.SessionID, ordinal, source.TargetRefID, source.Revision, source.Role); e != nil {
			return e
		}
	}
	raw, e := json.Marshal(sources)
	if e != nil {
		return e
	}
	if e = m.admit(ctx, map[string]any{"session_id": m.SessionID, "ordinal": ordinal, "source_count": len(sources), "sources_digest": soloDigest(raw)}); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO solo_effect_seals(session_id,ordinal,source_count,sources_digest) VALUES(?,?,?,?)`, m.SessionID, ordinal, len(sources), soloDigest(raw))
	return e
}

func completeSoloApply(ctx context.Context, tx *sql.Tx, m soloApplyContext, value any, sources []soloPayloadSource, at time.Time) error {
	result, e := newSoloSourcedPayload(m.Core, m.Principal, m.Project, m.Epoch, at.UnixMicro(), value, sources)
	if e != nil {
		return e
	}
	for _, v := range []any{result, map[string]any{"admission_id": m.AdmissionID, "consumer": m.Consumer, "work_digest": m.WorkDigest, "result_payload_id": result.ID, "completed_at": at.UnixMicro()}} {
		if e = m.admit(ctx, v); e != nil {
			return e
		}
	}
	if e = insertSoloPayload(ctx, tx, result); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO solo_session_consumer_receipts(admission_id,consumer,work_digest,result_payload_id,completed_at) VALUES(?,?,?,?,?)`, m.AdmissionID, m.Consumer, m.WorkDigest, result.ID, at.UnixMicro())
	return e
}

// Each path names an actually written canonical field or retained policy field.
func soloAtomFields(before, after soloAtomImage) ([]string, error) {
	a, e := json.Marshal(before)
	if e != nil {
		return nil, e
	}
	b, e := json.Marshal(after)
	if e != nil {
		return nil, e
	}
	// Presence is represented by create/edge semantics, not a canonical atom field.
	var l, r map[string]json.RawMessage
	if e = json.Unmarshal(a, &l); e != nil {
		return nil, e
	}
	if e = json.Unmarshal(b, &r); e != nil {
		return nil, e
	}
	fields := []string{}
	for _, group := range []string{"atom", "object"} {
		var old, final map[string]json.RawMessage
		if before.Present {
			if e = json.Unmarshal(l[group], &old); e != nil {
				return nil, e
			}
		}
		if e = json.Unmarshal(r[group], &final); e != nil {
			return nil, e
		}
		for key, value := range final {
			if !reflect.DeepEqual(old[key], value) {
				fields = append(fields, group+"."+key)
			}
		}
		for key := range old {
			if _, ok := final[key]; !ok {
				fields = append(fields, group+"."+key)
			}
		}
	}
	slices.Sort(fields)
	return fields, nil
}
