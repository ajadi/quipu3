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

var invalidationClock func() time.Time
var invalidationFaultSeam func(string) error

func invalidationNow() time.Time {
	if invalidationClock != nil {
		return invalidationClock().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func invalidationFault(phase string) error {
	if invalidationFaultSeam != nil {
		return invalidationFaultSeam(phase)
	}
	return nil
}

type invalidationBarrier struct {
	version, dependents int
	cursor              string
	pending             bool
	recorded            int64
}

func loadInvalidationBarrier(ctx context.Context, tx *sql.Tx, id string, proveCohort bool) (invalidationBarrier, error) {
	var b invalidationBarrier
	if err := supersessionContextCurrent(ctx); err != nil {
		return b, err
	}
	var actual int
	err := tx.QueryRowContext(ctx, `SELECT b.source_version,b.dependents,b.cursor,b.pending,b.recorded_at,a.current_version
	 FROM knowledge_dependency_barriers b JOIN assertions a ON a.assertion_id=b.assertion_id WHERE b.assertion_id=?`, id).
		Scan(&b.version, &b.dependents, &b.cursor, &b.pending, &b.recorded, &actual)
	if current := supersessionContextCurrent(ctx); current != nil {
		return b, current
	}
	if err != nil || actual != b.version || b.version < 1 || b.version > 1024 || b.dependents < 1 || b.dependents > domain.MaxKnowledgePerStore || b.cursor != "" && domain.ValidateID(b.cursor) != nil {
		return b, knowledgeNotFound()
	}
	if proveCohort {
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=?1
		 UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=?1)`, id).Scan(&count)
		if current := supersessionContextCurrent(ctx); current != nil {
			return b, current
		}
		if err != nil || count != b.dependents {
			return b, knowledgeNotFound()
		}
	}
	return b, nil
}

// All pre-authority predicates use normalized scalar witnesses, never body/request.
func knowledgeInvalidationProof(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) error {
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	var faulty bool
	err := tx.QueryRowContext(ctx, `SELECT
	 NOT EXISTS(SELECT 1 FROM knowledge_invalidation_projection WHERE knowledge_id=?1 AND revision=?2)
	 OR (SELECT count(*) FROM knowledge_current_dependencies WHERE knowledge_id=?1)<>?3
	 OR (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2)<>?3
	 OR EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2)
	 OR EXISTS(SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2
	 EXCEPT SELECT assertion_id,revision,assertion_version,role,evidence_id FROM knowledge_current_dependencies WHERE knowledge_id=?1)
	 OR EXISTS(SELECT assertion_id FROM knowledge_source_identities WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id FROM knowledge_current_dependencies WHERE knowledge_id=?1)
	 OR EXISTS(SELECT assertion_id FROM knowledge_current_dependencies WHERE knowledge_id=?1
	 EXCEPT SELECT assertion_id FROM knowledge_source_identities WHERE knowledge_id=?1)
	 OR EXISTS(SELECT 1 FROM knowledge_invalidation_projection p WHERE p.knowledge_id=?1 AND p.stale=1
	 AND NOT EXISTS(SELECT 1 FROM knowledge_current_dependencies d JOIN assertions a ON a.assertion_id=d.assertion_id
	 WHERE d.knowledge_id=p.knowledge_id AND d.assertion_version<>a.current_version))`, m.id, m.head, m.sourceCount).Scan(&faulty)
	if current := supersessionContextCurrent(ctx); current != nil {
		return current
	}
	if err != nil {
		return err
	}
	if faulty {
		return knowledgeNotFound()
	}
	for _, source := range m.sources {
		b, err := loadInvalidationBarrier(ctx, tx, source.ref.AssertionID, false)
		if err != nil || b.version != source.current {
			if current := supersessionContextCurrent(ctx); current != nil {
				return current
			}
			return knowledgeNotFound()
		}
	}
	return supersessionContextCurrent(ctx)
}

func invalidationMergeAccess(a *knowledgeAccess, b knowledgeAccess) {
	a.decisions = append(a.decisions, b.decisions...)
	if a.expires.IsZero() || b.expires.Before(a.expires) {
		a.expires = b.expires
	}
}

// Before arming COMMIT, retain every original decision while collecting a batch.
func invalidationAccessCurrent(ctx context.Context, tx epochQuerier, a knowledgeAccess) error {
	if !a.expires.IsZero() && !time.Now().Before(a.expires) {
		return domain.Fail("policy_rejected", "original invalidation authority expired")
	}
	if err := supersessionContextCurrent(ctx); err != nil {
		return err
	}
	for _, access := range a.decisions {
		if err := access.currentUsing(ctx, tx); err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}

func (s *Store) invalidationSourceAccess(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, ref domain.KnowledgeSource) (knowledgeSource, knowledgeAccess, error) {
	var access knowledgeAccess
	info, err := knowledgeLoadSource(ctx, tx, ref)
	if err != nil {
		return info, access, err
	}
	live := info
	if info.current != ref.Version {
		live, err = knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: ref.AssertionID, Version: info.current, Role: "unknown"})
		if err != nil {
			return info, access, err
		}
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return info, access, err
	}
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return info, access, err
	}
	for _, root := range []struct{ id, scopes string }{{ref.AssertionID, info.founding}, {info.evidence, info.scopes}, {live.evidence, live.scopes}} {
		object, err := provenanceObject(root.id, root.scopes)
		if err != nil {
			return info, access, knowledgeNotFound()
		}
		snapshot.Objects[root.id] = object
	}
	decision, err := resolvePacketAuthority(ctx, snapshot, principal, selector, "get", time.Now().UTC())
	if err != nil {
		return info, access, knowledgeNotFound()
	}
	for _, object := range snapshot.Objects {
		if !episodePermitted(snapshot, decision, object) {
			return info, access, knowledgeNotFound()
		}
	}
	access.decisions = []*authorizedAccess{{store: s, decision: decision}}
	access.expires = decision.ExpiresAt
	return info, access, invalidationAccessCurrent(ctx, tx, access)
}

func (s *Store) invalidationKnowledgeAccess(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, m knowledgeMetadata) (access knowledgeAccess, retErr error) {
	defer func() { retErr = knowledgeFailure(ctx, ctx, access.expires, retErr) }()
	var err error
	access, err = s.knowledgeAuthority(ctx, tx, principal, selector, m, "write", false)
	if err != nil {
		return access, err
	}
	work, cancel := context.WithDeadline(ctx, access.expires)
	defer cancel()
	if err = invalidationAccessCurrent(work, tx, access); err != nil {
		return access, err
	}
	get, err := s.knowledgeAuthority(work, tx, principal, selector, m, "get", false)
	if err != nil {
		return access, err
	}
	invalidationMergeAccess(&access, get)
	work, cancelGet := context.WithDeadline(work, access.expires)
	defer cancelGet()
	live := m
	live.sources = slices.Clone(m.sources)
	changed := false
	for i, info := range m.sources {
		if err = invalidationAccessCurrent(work, tx, access); err != nil {
			return access, err
		}
		if info.current != info.ref.Version {
			changed = true
			live.sources[i], err = knowledgeLoadSource(work, tx, domain.KnowledgeSource{AssertionID: info.ref.AssertionID, Version: info.current, Role: info.ref.Role})
			if err != nil {
				return access, err
			}
		}
	}
	if err = invalidationAccessCurrent(work, tx, access); err != nil {
		return access, err
	}
	if changed {
		get, err = s.knowledgeAuthority(work, tx, principal, selector, live, "get", false)
		if err != nil {
			return access, err
		}
		invalidationMergeAccess(&access, get)
	}
	return access, invalidationAccessCurrent(work, tx, access)
}

func invalidationBatchHash(participants []domain.KnowledgeInvalidationParticipant) string {
	raw, _ := json.Marshal(participants)
	return knowledgeHash(raw)
}

func invalidationCohort(ctx context.Context, tx *sql.Tx, id, cursor string, limit int) ([]string, error) {
	if err := supersessionContextCurrent(ctx); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT knowledge_id FROM knowledge_source_identities WHERE assertion_id=?1 AND knowledge_id>?2
	 UNION SELECT knowledge_id FROM knowledge_current_dependencies WHERE assertion_id=?1 AND knowledge_id>?2
	 ORDER BY knowledge_id LIMIT ?3`, id, cursor, limit)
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
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return ids, supersessionContextCurrent(ctx)
}

func (s *Store) invalidationRetry(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, command, fingerprint string) (_ domain.KnowledgeInvalidationReceipt, found bool, retErr error) {
	var zero domain.KnowledgeInvalidationReceipt
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(transaction.parent, ctx, expiry, retErr) }()
	var source, first, last, digest string
	var version, count int
	var recorded int64
	var finished bool
	err := transaction.tx.QueryRowContext(ctx, `SELECT assertion_id,source_version,first_cursor,last_cursor,finished,participant_count,participants_hash,recorded_at
	 FROM knowledge_invalidation_commands WHERE principal=? AND command_id=?`, principal, command).
		Scan(&source, &version, &first, &last, &finished, &count, &digest, &recorded)
	if current := supersessionContextCurrent(ctx); current != nil {
		return zero, false, current
	}
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, err
	}
	if domain.ValidateID(source) != nil || version < 1 || version > 1024 || count < 0 || count > 16 || first != "" && domain.ValidateID(first) != nil || last != "" && domain.ValidateID(last) != nil || last < first || count > 0 && last <= first || count == 0 && (last != first || !finished) {
		return zero, true, knowledgeNotFound()
	}
	rows, err := transaction.tx.QueryContext(ctx, `SELECT knowledge_id,revision,stale FROM knowledge_invalidation_participants
	 WHERE principal=? AND command_id=? ORDER BY knowledge_id LIMIT 17`, principal, command)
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
		if domain.ValidateID(p.KnowledgeID) != nil || p.KnowledgeID <= first || p.KnowledgeID > last || p.Revision < 1 || p.Revision > 1024 {
			rows.Close()
			return zero, true, knowledgeNotFound()
		}
		participants = append(participants, p)
	}
	err = rows.Err()
	rows.Close()
	if current := supersessionContextCurrent(ctx); current != nil {
		return zero, true, current
	}
	if err != nil || len(participants) != count || invalidationBatchHash(participants) != digest || count > 0 && participants[count-1].KnowledgeID != last {
		return zero, true, knowledgeNotFound()
	}
	_, access, err := s.invalidationSourceAccess(ctx, transaction.tx, principal, selector, domain.KnowledgeSource{AssertionID: source, Version: version, Role: "unknown"})
	if err != nil {
		return zero, true, err
	}
	expiry = access.expires
	work, cancel := context.WithDeadline(ctx, access.expires)
	defer cancel()
	if _, err = loadInvalidationBarrier(work, transaction.tx, source, true); err != nil {
		return zero, true, err
	}
	for _, p := range participants {
		if err = invalidationAccessCurrent(work, transaction.tx, access); err != nil {
			return zero, true, err
		}
		m, err := loadKnowledgeMetadata(work, transaction.tx, p.KnowledgeID, p.Revision)
		if err != nil || !slices.Contains(m.fixed, source) || m.recorded > recorded {
			return zero, true, knowledgeNotFound()
		}
		issued, err := s.invalidationKnowledgeAccess(work, transaction.tx, principal, selector, m)
		if err != nil {
			return zero, true, err
		}
		invalidationMergeAccess(&access, issued)
		expiry = access.expires
		work, cancel = context.WithDeadline(work, access.expires)
		defer cancel()
	}
	if err = invalidationAccessCurrent(work, transaction.tx, access); err != nil {
		return zero, true, err
	}
	work, err = transaction.arm(access.expires)
	if err != nil {
		return zero, true, err
	}
	var matches bool
	err = transaction.tx.QueryRowContext(work, "SELECT fingerprint=? FROM knowledge_invalidation_commands WHERE principal=? AND command_id=?", fingerprint, principal, command).Scan(&matches)
	if err != nil {
		return zero, true, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, true, err
	}
	if !matches {
		return zero, true, domain.Fail("conflict", "invalidation command changed")
	}
	when := time.UnixMicro(recorded).UTC()
	if when.Year() < 1 || when.Year() > 9999 {
		return zero, true, knowledgeNotFound()
	}
	if err = transaction.close(); err != nil {
		return zero, true, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, true, err
	}
	return domain.KnowledgeInvalidationReceipt{Version: 1, CommandID: command, AssertionID: source, SourceVersion: version, Participants: participants, RecordedAt: when}, true, nil
}

func (s *Store) SweepKnowledgeInvalidation(parent context.Context, principal string, selector *scopepolicy.Selector, request domain.KnowledgeInvalidationSweep, admit scopepolicy.Admission) (_ domain.KnowledgeInvalidationReceipt, retErr error) {
	var zero domain.KnowledgeInvalidationReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete invalidation admission is required")
	}
	request, err := domain.NormalizeKnowledgeInvalidationSweep(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(principal, selector, "sweep_knowledge_invalidation", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	if receipt, found, err := s.invalidationRetry(ctx, transaction, principal, selector, request.CommandID, fingerprint); found || err != nil {
		return receipt, err
	}
	info, access, err := s.invalidationSourceAccess(ctx, transaction.tx, principal, selector, domain.KnowledgeSource{AssertionID: request.AssertionID, Version: request.SourceVersion, Role: "unknown"})
	if err != nil {
		return zero, err
	}
	expiry = access.expires
	work, cancelSource := context.WithDeadline(ctx, expiry)
	defer cancelSource()
	b, err := loadInvalidationBarrier(work, transaction.tx, request.AssertionID, true)
	if err != nil {
		return zero, err
	}
	if info.current != request.SourceVersion || b.version != request.SourceVersion {
		return zero, domain.Fail("conflict", "invalidation source revision changed")
	}
	ids := []string{}
	if b.pending {
		ids, err = invalidationCohort(work, transaction.tx, request.AssertionID, b.cursor, request.BatchSize)
		if err != nil {
			return zero, err
		}
	}
	participants := []domain.KnowledgeInvalidationParticipant{}
	metadata := []knowledgeMetadata{}
	for _, id := range ids {
		if err = invalidationAccessCurrent(work, transaction.tx, access); err != nil {
			return zero, err
		}
		m, err := loadKnowledgeMetadata(work, transaction.tx, id, 0)
		if err != nil || !slices.Contains(m.fixed, request.AssertionID) {
			return zero, knowledgeNotFound()
		}
		issued, err := s.invalidationKnowledgeAccess(work, transaction.tx, principal, selector, m)
		if err != nil {
			return zero, err
		}
		invalidationMergeAccess(&access, issued)
		expiry = access.expires
		work, cancel = context.WithDeadline(work, expiry)
		defer cancel()
		metadata = append(metadata, m)
		participants = append(participants, domain.KnowledgeInvalidationParticipant{KnowledgeID: id, Revision: m.head, Stale: !knowledgeRootsCurrent(m)})
	}
	if err = invalidationAccessCurrent(work, transaction.tx, access); err != nil {
		return zero, err
	}
	work, err = transaction.arm(access.expires)
	if err != nil {
		return zero, err
	}
	last := b.cursor
	if len(ids) > 0 {
		last = ids[len(ids)-1]
	}
	remaining, err := invalidationCohort(work, transaction.tx, request.AssertionID, last, 1)
	if err != nil {
		return zero, transaction.contextError(err)
	}
	return s.persistInvalidation(work, transaction, access, principal, request, intent, fingerprint, b, last, len(remaining) == 0, metadata, participants, admit)
}

func (s *Store) persistInvalidation(work context.Context, transaction *leaseTransaction, access knowledgeAccess, principal string, request domain.KnowledgeInvalidationSweep, intent []byte, fingerprint string, barrier invalidationBarrier, last string, finished bool, metadata []knowledgeMetadata, participants []domain.KnowledgeInvalidationParticipant, admit scopepolicy.Admission) (domain.KnowledgeInvalidationReceipt, error) {
	var zero domain.KnowledgeInvalidationReceipt
	if err := access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	var ownerCount, allCount int
	if err := transaction.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM knowledge_invalidation_commands WHERE principal=?),
	 (SELECT count(*) FROM knowledge_invalidation_commands)`, principal).Scan(&ownerCount, &allCount); err != nil {
		return zero, transaction.contextError(err)
	}
	if err := access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if ownerCount >= domain.MaxInvalidationOwnerCommands || allCount >= domain.MaxInvalidationStoreCommands {
		return zero, domain.Fail("not_available", "invalidation receipt capacity is unavailable")
	}
	now := invalidationNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.UnixMicro() < barrier.recorded {
		return zero, domain.Fail("not_available", "invalidation recorded clock is unavailable")
	}
	receipt := domain.KnowledgeInvalidationReceipt{Version: 1, CommandID: request.CommandID, AssertionID: request.AssertionID, SourceVersion: request.SourceVersion, Participants: participants, RecordedAt: now}
	type participantAdmission struct {
		KnowledgeID string                              `json:"knowledge_id"`
		Revision    int                                 `json:"revision"`
		Members     json.RawMessage                     `json:"memberships"`
		Sources     []domain.KnowledgeEvidenceReference `json:"sources"`
	}
	proofs := []participantAdmission{}
	for _, m := range metadata {
		if now.UnixMicro() < m.recorded {
			return zero, domain.Fail("not_available", "invalidation recorded clock is unavailable")
		}
		proofs = append(proofs, participantAdmission{m.id, m.head, json.RawMessage(m.members), knowledgeSourceViews(m)})
	}
	digest := invalidationBatchHash(participants)
	candidate := struct {
		Capability   string                              `json:"capability"`
		Principal    string                              `json:"principal"`
		Intent       json.RawMessage                     `json:"intent"`
		Fingerprint  string                              `json:"fingerprint"`
		Receipt      domain.KnowledgeInvalidationReceipt `json:"receipt"`
		FirstCursor  string                              `json:"first_cursor"`
		LastCursor   string                              `json:"last_cursor"`
		Finished     bool                                `json:"finished"`
		BatchHash    string                              `json:"participants_hash"`
		Participants []participantAdmission              `json:"participant_authority"`
	}{"direct-knowledge-invalidation/v1", principal, json.RawMessage(intent), fingerprint, receipt, barrier.cursor, last, finished, digest, proofs}
	raw, err := json.Marshal(candidate)
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, domain.Fail("not_available", "invalidation admission envelope is unavailable")
	}
	if err = admitAuthorization(work, admit, json.RawMessage(intent)); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = admitAuthorization(work, admit, json.RawMessage(raw)); err != nil {
		return zero, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	for _, m := range metadata {
		var actual int
		if err = transaction.tx.QueryRowContext(work, "SELECT revision FROM knowledge_heads WHERE knowledge_id=?", m.id).Scan(&actual); err != nil || actual != m.head {
			return zero, domain.Fail("conflict", "invalidation Knowledge head changed")
		}
		if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
			return zero, err
		}
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO knowledge_invalidation_commands VALUES(?,?,?,?,?,?,?,?,?,?,?)", principal, request.CommandID, request.AssertionID, request.SourceVersion, fingerprint, barrier.cursor, last, finished, len(participants), digest, now.UnixMicro()); err != nil {
		return zero, transaction.contextError(err)
	}
	for _, p := range participants {
		if _, err = transaction.tx.ExecContext(work, "INSERT INTO knowledge_invalidation_participants VALUES(?,?,?,?,?)", principal, request.CommandID, p.KnowledgeID, p.Revision, p.Stale); err != nil {
			return zero, transaction.contextError(err)
		}
		if p.Stale {
			if _, err = transaction.tx.ExecContext(work, "UPDATE knowledge_invalidation_projection SET stale=1 WHERE knowledge_id=? AND revision=? AND stale=0", p.KnowledgeID, p.Revision); err != nil {
				return zero, transaction.contextError(err)
			}
		}
	}
	if barrier.pending {
		updated, err := transaction.tx.ExecContext(work, "UPDATE knowledge_dependency_barriers SET cursor=?,pending=? WHERE assertion_id=? AND source_version=? AND cursor=? AND pending=1", last, !finished, request.AssertionID, request.SourceVersion, barrier.cursor)
		if err != nil {
			return zero, transaction.contextError(err)
		}
		if n, err := updated.RowsAffected(); err != nil || n != 1 {
			return zero, domain.Fail("conflict", "invalidation checkpoint changed")
		}
	}
	if err = invalidationFault("before_commit"); err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if err = invalidationFault("after_commit"); err != nil {
		return zero, err
	}
	if err = transaction.close(); err != nil {
		return zero, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, err
	}
	return receipt, nil
}
