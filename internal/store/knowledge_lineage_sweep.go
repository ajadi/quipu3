package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type lineageFrontierStep struct {
	Node, First, Last string
	Done, Start       bool
	Children          []string
}

// Current child heads, across every selected parent revision. Only scalar indices
// are read here: the caller must authorize each returned child before admission.
func lineageChildren(ctx context.Context, tx *sql.Tx, node, cursor string, limit int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT e.knowledge_id FROM knowledge_parent_edges e
 JOIN knowledge_heads h ON h.knowledge_id=e.knowledge_id AND h.revision=e.revision
 WHERE e.parent_id=? AND e.knowledge_id>? ORDER BY e.knowledge_id LIMIT ?`, node, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		if domain.ValidateID(id) != nil {
			return nil, knowledgeNotFound()
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func lineageStep(ctx context.Context, tx *sql.Tx, r domain.KnowledgeLineageSweep) (lineageFrontierStep, error) {
	var step lineageFrontierStep
	var seed, head int
	if err := tx.QueryRowContext(ctx, `SELECT b.revision,h.revision FROM knowledge_lineage_barriers b JOIN knowledge_heads h ON h.knowledge_id=b.knowledge_id WHERE b.knowledge_id=? AND b.recorded_at=h.recorded_at`, r.KnowledgeID).Scan(&seed, &head); err != nil || seed != head {
		return step, knowledgeNotFound()
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_lineage_frontier WHERE origin_id=? AND origin_revision=? AND node_id=?)`, r.KnowledgeID, r.Revision, r.KnowledgeID).Scan(&exists); err != nil {
		return step, err
	}
	if !exists {
		if seed != r.Revision {
			return step, domain.Fail("conflict", "lineage origin revision changed")
		}
		step.Node = r.KnowledgeID
		step.Start = true
	} else {
		err := tx.QueryRowContext(ctx, `SELECT node_id,cursor FROM knowledge_lineage_frontier WHERE origin_id=? AND origin_revision=? AND done=0 ORDER BY node_id LIMIT 1`, r.KnowledgeID, r.Revision).Scan(&step.Node, &step.First)
		if errors.Is(err, sql.ErrNoRows) {
			return step, nil
		}
		if err != nil {
			return step, err
		}
	}
	if domain.ValidateID(step.Node) != nil || step.First != "" && domain.ValidateID(step.First) != nil {
		return step, knowledgeNotFound()
	}
	ids, err := lineageChildren(ctx, tx, step.Node, step.First, r.BatchSize-1)
	if err != nil {
		return step, err
	}
	// Discover at most batch-1 children; the expanded node consumes one slot.
	// A full page leaves this node pending until a later authorized command
	// observes exhaustion. No unadmitted lookahead influences durable state.
	step.Children = ids
	step.Last = step.First
	if len(ids) > 0 {
		step.Last = ids[len(ids)-1]
	}
	step.Done = len(ids) < r.BatchSize-1
	return step, nil
}

func (s *Store) lineageAuthorize(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, id string, revision int) (knowledgeMetadata, knowledgeAccess, error) {
	m, err := loadKnowledgeMetadata(ctx, tx, id, revision)
	if err != nil {
		return m, knowledgeAccess{}, err
	}
	a, err := s.invalidationKnowledgeAccess(ctx, tx, principal, selector, m)
	if err == nil {
		err = lineageAllMemberships(ctx, tx, m, a)
	}
	return m, a, err
}

// Mechanical traversal is derived work: one readable membership cannot stand
// for another contributor restriction. The first decision is target WRITE;
// Later GET decisions cover their own selected or live contributor snapshots.
func lineageAllMemberships(ctx context.Context, tx *sql.Tx, m knowledgeMetadata, a knowledgeAccess) error {
	objects := map[string][]string{}
	add := func(id, raw string) error {
		scopes, err := knowledgeScopes(raw)
		if err != nil {
			return knowledgeNotFound()
		}
		objects[id] = append(objects[id], scopes...)
		return nil
	}
	if err := add(m.id, m.members); err != nil {
		return err
	}
	for _, ancestor := range m.ancestors {
		if err := add(ancestor.id, ancestor.members); err != nil {
			return err
		}
	}
	for _, source := range m.sources {
		if err := add(source.ref.AssertionID, source.founding); err != nil {
			return err
		}
		if err := add(source.evidence, source.scopes); err != nil {
			return err
		}
		if source.current != source.ref.Version {
			live, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: source.ref.AssertionID, Version: source.current, Role: source.ref.Role})
			if err != nil {
				return err
			}
			if err = add(live.evidence, live.scopes); err != nil {
				return err
			}
		}
	}
	covered := map[string]bool{}
	for i, decision := range a.decisions {
		for id, scopes := range objects {
			if i == 0 && id != m.id {
				continue
			}
			permission, ok := decision.decision.Permissions[id]
			if !ok && i != 0 {
				continue
			}
			if !ok || permission.ProvenanceState != "available" {
				return knowledgeNotFound()
			}
			for _, scope := range scopes {
				if !slices.ContainsFunc(permission.Witnesses, func(w scopepolicy.Witness) bool { return w.Scope == scope }) {
					return knowledgeNotFound()
				}
			}
			if i != 0 {
				covered[id] = true
			}
		}
	}
	for id := range objects {
		if !covered[id] {
			return knowledgeNotFound()
		}
	}
	return invalidationAccessCurrent(ctx, tx, a)
}

func (s *Store) lineageRetry(ctx context.Context, g *leaseTransaction, principal string, selector *scopepolicy.Selector, r domain.KnowledgeLineageSweep, fingerprint string) (domain.KnowledgeLineageSweepReceipt, bool, error) {
	var zero domain.KnowledgeLineageSweepReceipt
	var id, digest string
	var revision, count int
	var recorded int64
	err := g.tx.QueryRowContext(ctx, `SELECT origin_id,origin_revision,participant_count,participants_hash,recorded_at FROM knowledge_lineage_sweep_commands WHERE principal=? AND command_id=?`, principal, r.CommandID).Scan(&id, &revision, &count, &digest, &recorded)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, true, err
	}
	if domain.ValidateID(id) != nil || revision < 1 || revision > 1024 || count < 0 || count > 16 {
		return zero, true, knowledgeNotFound()
	}
	_, access, err := s.lineageAuthorize(ctx, g.tx, principal, selector, id, revision)
	if err != nil {
		return zero, true, err
	}
	rows, err := g.tx.QueryContext(ctx, `SELECT knowledge_id,revision,stale FROM knowledge_lineage_sweep_participants WHERE principal=? AND command_id=? ORDER BY knowledge_id LIMIT 17`, principal, r.CommandID)
	if err != nil {
		return zero, true, err
	}
	participants := []domain.KnowledgeInvalidationParticipant{}
	for rows.Next() {
		var p domain.KnowledgeInvalidationParticipant
		if err = rows.Scan(&p.KnowledgeID, &p.Revision, &p.Stale); err != nil {
			rows.Close()
			return zero, true, err
		}
		participants = append(participants, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, true, err
	}
	if len(participants) != count || invalidationBatchHash(participants) != digest {
		return zero, true, knowledgeNotFound()
	}
	for _, p := range participants {
		if domain.ValidateID(p.KnowledgeID) != nil || p.Revision < 1 || p.Revision > 1024 {
			return zero, true, knowledgeNotFound()
		}
		m, a, err := s.lineageAuthorize(ctx, g.tx, principal, selector, p.KnowledgeID, p.Revision)
		if err != nil {
			return zero, true, err
		}
		if m.recorded > recorded {
			return zero, true, knowledgeNotFound()
		}
		invalidationMergeAccess(&access, a)
		if err = invalidationAccessCurrent(ctx, g.tx, access); err != nil {
			return zero, true, err
		}
	}
	if err = invalidationAccessCurrent(ctx, g.tx, access); err != nil {
		return zero, true, err
	}
	var matches bool
	if err = g.tx.QueryRowContext(ctx, `SELECT fingerprint=? FROM knowledge_lineage_sweep_commands WHERE principal=? AND command_id=?`, fingerprint, principal, r.CommandID).Scan(&matches); err != nil {
		return zero, true, err
	}
	if !matches {
		return zero, true, domain.Fail("conflict", "lineage command already exists")
	}
	when := time.UnixMicro(recorded).UTC()
	if when.Year() < 1 || when.Year() > 9999 {
		return zero, true, knowledgeNotFound()
	}
	if err = g.close(); err != nil {
		return zero, true, err
	}
	if err = invalidationAccessCurrent(g.parent, s.db, access); err != nil {
		return zero, true, err
	}
	return domain.KnowledgeLineageSweepReceipt{Version: 1, CommandID: r.CommandID, KnowledgeID: id, Revision: revision, Participants: participants, RecordedAt: when}, true, nil
}

func (s *Store) SweepKnowledgeLineage(parent context.Context, principal string, selector *scopepolicy.Selector, r domain.KnowledgeLineageSweep, admit scopepolicy.Admission) (_ domain.KnowledgeLineageSweepReceipt, retErr error) {
	var zero domain.KnowledgeLineageSweepReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete lineage admission is required")
	}
	r, err := domain.NormalizeKnowledgeLineageSweep(r)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(principal, selector, "sweep_knowledge_lineage", r)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer g.close()
	if receipt, found, err := s.lineageRetry(ctx, g, principal, selector, r, fingerprint); found || err != nil {
		return receipt, err
	}
	origin, access, err := s.lineageAuthorize(ctx, g.tx, principal, selector, r.KnowledgeID, r.Revision)
	if err != nil {
		return zero, err
	}
	expiry = access.expires
	work, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	step, err := lineageStep(work, g.tx, r)
	if err != nil {
		return zero, err
	}
	participants := []domain.KnowledgeInvalidationParticipant{}
	metadata := []knowledgeMetadata{origin}
	ids := append([]string{}, step.Children...)
	if step.Node != "" {
		ids = append(ids, step.Node)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		if err = invalidationAccessCurrent(work, g.tx, access); err != nil {
			return zero, err
		}
		m, a, err := s.lineageAuthorize(work, g.tx, principal, selector, id, 0)
		if err != nil {
			return zero, err
		}
		invalidationMergeAccess(&access, a)
		expiry = access.expires
		work, cancel = context.WithDeadline(work, expiry)
		defer cancel()
		metadata = append(metadata, m)
		participants = append(participants, domain.KnowledgeInvalidationParticipant{KnowledgeID: id, Revision: m.head, Stale: m.lineageStale || !knowledgeRootsCurrent(m)})
	}
	if err = invalidationAccessCurrent(work, g.tx, access); err != nil {
		return zero, err
	}
	work, err = g.arm(expiry)
	if err != nil {
		return zero, err
	}
	return s.persistLineageStep(work, g, access, principal, r, intent, fingerprint, step, metadata, participants, admit)
}

func (s *Store) persistLineageStep(ctx context.Context, g *leaseTransaction, access knowledgeAccess, principal string, r domain.KnowledgeLineageSweep, intent []byte, fingerprint string, step lineageFrontierStep, metadata []knowledgeMetadata, participants []domain.KnowledgeInvalidationParticipant, admit scopepolicy.Admission) (domain.KnowledgeLineageSweepReceipt, error) {
	var zero domain.KnowledgeLineageSweepReceipt
	if err := access.current(ctx, g.tx, g); err != nil {
		return zero, err
	}
	var owned, total, frontier int
	if err := g.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM knowledge_lineage_sweep_commands WHERE principal=?),(SELECT count(*) FROM knowledge_lineage_sweep_commands),(SELECT count(*) FROM knowledge_lineage_frontier)`, principal).Scan(&owned, &total, &frontier); err != nil {
		return zero, err
	}
	added := 0
	if step.Start {
		added++
	}
	for _, id := range step.Children {
		var exists bool
		if err := g.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_lineage_frontier WHERE origin_id=? AND origin_revision=? AND node_id=?)`, r.KnowledgeID, r.Revision, id).Scan(&exists); err != nil {
			return zero, err
		}
		if !exists {
			added++
		}
	}
	if owned >= domain.MaxInvalidationOwnerCommands || total >= domain.MaxInvalidationStoreCommands || frontier+added > domain.MaxKnowledgePerStore {
		return zero, domain.Fail("not_available", "lineage inventory capacity is unavailable")
	}
	now := invalidationNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 {
		return zero, domain.Fail("not_available", "lineage recorded clock is unavailable")
	}
	receipt := domain.KnowledgeLineageSweepReceipt{Version: 1, CommandID: r.CommandID, KnowledgeID: r.KnowledgeID, Revision: r.Revision, Participants: participants, RecordedAt: now}
	type proof struct {
		ID       string                              `json:"knowledge_id"`
		Revision int                                 `json:"revision"`
		Members  json.RawMessage                     `json:"memberships"`
		Sources  []domain.KnowledgeEvidenceReference `json:"sources"`
	}
	proofs := []proof{}
	for _, m := range metadata {
		if m.recorded > now.UnixMicro() {
			return zero, domain.Fail("not_available", "lineage recorded clock is unavailable")
		}
		proofs = append(proofs, proof{m.id, m.revision, json.RawMessage(m.members), knowledgeSourceViews(m)})
	}
	digest := invalidationBatchHash(participants)
	raw, err := json.Marshal(struct {
		Capability  string                              `json:"capability"`
		Principal   string                              `json:"principal"`
		Intent      json.RawMessage                     `json:"intent"`
		Fingerprint string                              `json:"fingerprint"`
		Step        lineageFrontierStep                 `json:"private_step"`
		Receipt     domain.KnowledgeLineageSweepReceipt `json:"receipt"`
		Hash        string                              `json:"participants_hash"`
		Authority   []proof                             `json:"participant_authority"`
	}{"knowledge-lineage-traversal/v1", principal, json.RawMessage(intent), fingerprint, step, receipt, digest, proofs})
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, domain.Fail("not_available", "lineage admission envelope is unavailable")
	}
	if err = admitAuthorization(ctx, admit, json.RawMessage(intent)); err != nil {
		return zero, g.contextError(err)
	}
	if err = access.current(ctx, g.tx, g); err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, admit, json.RawMessage(raw)); err != nil {
		return zero, g.contextError(err)
	}
	if err = access.current(ctx, g.tx, g); err != nil {
		return zero, err
	}
	for _, m := range metadata {
		var head int
		if err = g.tx.QueryRowContext(ctx, `SELECT revision FROM knowledge_heads WHERE knowledge_id=?`, m.id).Scan(&head); err != nil {
			return zero, g.contextError(err)
		}
		if head != m.head {
			return zero, domain.Fail("conflict", "Knowledge head changed during lineage traversal")
		}
		if err = knowledgeRecheckHeads(ctx, g.tx, m); err != nil {
			return zero, err
		}
	}
	if step.Start {
		if _, err = g.tx.ExecContext(ctx, `INSERT INTO knowledge_lineage_frontier VALUES(?,?,?,'',0)`, r.KnowledgeID, r.Revision, r.KnowledgeID); err != nil {
			return zero, g.contextError(err)
		}
	}
	for _, id := range step.Children {
		if _, err = g.tx.ExecContext(ctx, `INSERT INTO knowledge_lineage_frontier VALUES(?,?,?,'',0) ON CONFLICT(origin_id,origin_revision,node_id) DO NOTHING`, r.KnowledgeID, r.Revision, id); err != nil {
			return zero, g.contextError(err)
		}
	}
	if step.Node != "" {
		result, err := g.tx.ExecContext(ctx, `UPDATE knowledge_lineage_frontier SET cursor=?,done=? WHERE origin_id=? AND origin_revision=? AND node_id=? AND cursor=? AND done=0`, step.Last, step.Done, r.KnowledgeID, r.Revision, step.Node, step.First)
		if err != nil {
			return zero, g.contextError(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return zero, domain.Fail("conflict", "lineage continuation changed")
		}
	}
	if _, err = g.tx.ExecContext(ctx, `INSERT INTO knowledge_lineage_sweep_commands VALUES(?,?,?,?,?,?,?,?)`, principal, r.CommandID, r.KnowledgeID, r.Revision, fingerprint, len(participants), digest, now.UnixMicro()); err != nil {
		return zero, g.contextError(err)
	}
	for _, p := range participants {
		if _, err = g.tx.ExecContext(ctx, `INSERT INTO knowledge_lineage_sweep_participants VALUES(?,?,?,?,?)`, principal, r.CommandID, p.KnowledgeID, p.Revision, p.Stale); err != nil {
			return zero, g.contextError(err)
		}
	}
	if err = invalidationFault("before_commit"); err != nil {
		return zero, err
	}
	if err = access.current(ctx, g.tx, g); err != nil {
		return zero, err
	}
	if err = g.commit(); err != nil {
		return zero, err
	}
	if err = invalidationFault("after_commit"); err != nil {
		return zero, err
	}
	if err = g.close(); err != nil {
		return zero, err
	}
	if err = access.current(g.parent, s.db, g); err != nil {
		return zero, err
	}
	return receipt, nil
}
