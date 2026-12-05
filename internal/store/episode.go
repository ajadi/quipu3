package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Private TASK-114 seams never accept a caller clock or fault configuration.
var episodeClockSeam func() time.Time
var episodeFaultSeam func(string) error

func episodeNow() time.Time {
	if episodeClockSeam != nil {
		return episodeClockSeam().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func episodeFault(phase string) error {
	if episodeFaultSeam != nil {
		return episodeFaultSeam(phase)
	}
	return nil
}

func episodeNotFound() error { return domain.Fail("not_found", "episode is unavailable") }
func episodeSaturated() error {
	return domain.Fail("not_available", "episode resource ceiling reached")
}

// Inspect reference metadata in SQLite, never source payload. Missing off-page
// joins cannot turn an unauthorized root into an absent root.
const episodeBindingFaultQuery = `WITH candidate AS (SELECT ? AS episode_id) SELECT EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=(SELECT episode_id FROM candidate) AND (
EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.header) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.header,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.header,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=e.episode_id AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version') AND s.first_sequence=0))
OR EXISTS(SELECT 1 FROM json_each(e.header,'$.conditions.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.header,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.creator AND c.command_id=e.command_id AND c.operation='create' AND c.sequence=0 AND c.revision=1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=(SELECT episode_id FROM candidate) AND (
EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1) OR EXISTS(SELECT 1 FROM json_tree(e.entry) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*')) OR coalesce(json_type(e.entry,'$.sources'),'')<>'array' OR coalesce(json_array_length(e.entry,'$.sources'),0) NOT BETWEEN 1 AND 16
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence AND NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE s.evidence_id=json_extract(r.value,'$.evidence_id') AND s.version=json_extract(r.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.cause.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR EXISTS(SELECT 1 FROM json_each(e.entry,'$.outcome.sources') c WHERE NOT EXISTS(SELECT 1 FROM json_each(e.entry,'$.sources') r WHERE json_extract(r.value,'$.evidence_id')=json_extract(c.value,'$.evidence_id') AND json_extract(r.value,'$.version')=json_extract(c.value,'$.version')))
OR NOT EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=e.episode_id AND c.principal=e.principal AND c.command_id=e.command_id AND c.operation='append' AND c.sequence=e.sequence AND c.revision=e.sequence+1 AND c.recorded_at=e.recorded_at)
))
OR EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=(SELECT episode_id FROM candidate) AND NOT (
(s.first_sequence=0 AND EXISTS(SELECT 1 FROM episodes e,json_each(e.header,'$.sources') r WHERE e.episode_id=s.episode_id AND json_extract(r.value,'$.evidence_id')=s.evidence_id AND json_extract(r.value,'$.version')=s.version))
OR (s.first_sequence>0 AND s.first_sequence=coalesce((SELECT min(sequence) FROM episode_entry_sources es WHERE es.episode_id=s.episode_id AND es.evidence_id=s.evidence_id AND es.version=s.version),-1))
))`

type episodeMetadata struct {
	id, memberships                   string
	revision, entries, sources, bytes int
	recorded                          int64
	roots                             []domain.EpisodeReference
}

func loadEpisodeMetadata(ctx context.Context, tx *sql.Tx, id string) (episodeMetadata, error) {
	m := episodeMetadata{id: id}
	// Ordinary read/retry/append paths validate JSON bindings below. Reject a
	// sealed identity before that validation can touch the retained payload.
	if err := erasureIdentityAvailable(ctx, tx, "episode", id); err != nil {
		return m, err
	}
	err := tx.QueryRowContext(ctx, `SELECT e.memberships,h.revision,h.entry_count,h.source_count,h.payload_bytes,h.recorded_at
		FROM episodes e JOIN episode_heads h ON h.episode_id=e.episode_id WHERE e.episode_id=?`, id).
		Scan(&m.memberships, &m.revision, &m.entries, &m.sources, &m.bytes, &m.recorded)
	if errors.Is(err, sql.ErrNoRows) {
		return m, episodeNotFound()
	}
	if err != nil {
		return m, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT evidence_id,version FROM episode_sources WHERE episode_id=? ORDER BY evidence_id LIMIT ?", id, domain.MaxEpisodeSources+1)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		var ref domain.EpisodeReference
		if err = rows.Scan(&ref.EvidenceID, &ref.Version); err != nil {
			return m, err
		}
		if ref.EvidenceID == id || domain.ValidateID(ref.EvidenceID) != nil || ref.Version != 1 {
			return m, episodeNotFound()
		}
		m.roots = append(m.roots, ref)
	}
	if err = rows.Err(); err != nil {
		return m, err
	}
	if len(m.roots) < 1 || len(m.roots) > domain.MaxEpisodeSources || len(m.roots) != m.sources || m.entries < 0 || m.entries > domain.MaxEpisodeEntries || m.revision != m.entries+1 || m.bytes < 1 || m.bytes > domain.MaxEpisodeBytes {
		return m, episodeNotFound()
	}
	rows.Close()
	if err = validateEpisodeBindings(ctx, tx, m); err != nil {
		return m, err
	}
	return m, nil
}

func validateEpisodeBindings(ctx context.Context, tx *sql.Tx, m episodeMetadata) error {
	var faulty bool
	if err := tx.QueryRowContext(ctx, episodeBindingFaultQuery, m.id).Scan(&faulty); err != nil {
		return err
	}
	if faulty {
		return episodeNotFound()
	}
	var entryCount, commandCount int
	if err := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM episode_entries WHERE episode_id=?),(SELECT count(*) FROM episode_commands WHERE episode_id=?)", m.id, m.id).Scan(&entryCount, &commandCount); err != nil {
		return err
	}
	if entryCount != m.entries || commandCount != m.entries+1 {
		return episodeNotFound()
	}
	return nil
}

type episodeAccess struct {
	own, source *authorizedAccess
	expires     time.Time
}

func (a episodeAccess) currentUsing(ctx context.Context, q epochQuerier) error {
	if err := a.own.currentUsing(ctx, q); err != nil {
		return err
	}
	return a.source.currentUsing(ctx, q)
}

func (a episodeAccess) advanced() episodeAccess {
	// Each successful head insert/update increments the durable epoch once.
	own, source := a.own.clone(), a.source.clone()
	own.decision.Epoch++
	source.decision.Epoch++
	a.own, a.source = own, source
	return a
}

func episodePermitted(snapshot scopepolicy.Snapshot, decision scopepolicy.Decision, object scopepolicy.Object) bool {
	p, ok := decision.Permissions[object.ID]
	if !ok || p.ProvenanceState != "available" || len(p.Witnesses) == 0 || snapshot.AbsoluteDenied(decision, object.ID) {
		return false
	}
	for _, scope := range object.Guard.Restrictions {
		if _, ok := decision.Grants[scope]; !ok {
			return false
		}
	}
	return true
}

// Resolve both operations from one policy snapshot and metadata-only source
// rows. Neither unchanged Evidence write authority nor promoted raw roots are
// accepted. A same-ID object can never overwrite another object's restrictions.
func (s *Store) episodeAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, m episodeMetadata, operation string) (episodeAccess, error) {
	var zero episodeAccess
	if err := erasureIdentityAvailable(ctx, tx, "episode", m.id); err != nil {
		return zero, err
	}
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return zero, err
	}
	own, err := provenanceObject(m.id, m.memberships)
	if err != nil {
		return zero, episodeNotFound()
	}
	snapshot.Objects[m.id] = own
	for _, ref := range m.roots {
		if err = erasureIdentityAvailable(ctx, tx, "evidence", ref.EvidenceID); err != nil {
			return zero, err
		}
		if ref.Version != 1 || ref.EvidenceID == m.id {
			return zero, episodeNotFound()
		}
		var scopes string
		err = tx.QueryRowContext(ctx, "SELECT memberships FROM evidence_records WHERE evidence_id=?", ref.EvidenceID).Scan(&scopes)
		if errors.Is(err, sql.ErrNoRows) {
			return zero, episodeNotFound()
		}
		if err != nil {
			return zero, err
		}
		object, err := provenanceObject(ref.EvidenceID, scopes)
		if err != nil {
			return zero, episodeNotFound()
		}
		if prior, ok := snapshot.Objects[object.ID]; ok {
			// Exact immutable roots deduplicate; divergent restrictions fail closed.
			if temporalFingerprint(prior) != temporalFingerprint(object) {
				return zero, episodeNotFound()
			}
		} else {
			snapshot.Objects[object.ID] = object
		}
	}
	issued := soloAuthorityNow(ctx)
	ownDecision, err := soloResolve(ctx, snapshot, soloVariantCapture, principal, selector, operation, issued, false, m.id)
	if err != nil || !episodePermitted(snapshot, ownDecision, own) {
		return zero, episodeNotFound()
	}
	roots := make([]string, 0, len(m.roots))
	for _, ref := range m.roots {
		roots = append(roots, ref.EvidenceID)
	}
	sourceDecision, err := soloResolve(ctx, snapshot, soloVariantCapture, principal, selector, "get", issued, false, roots...)
	if err != nil {
		return zero, episodeNotFound()
	}
	for _, ref := range m.roots {
		if !episodePermitted(snapshot, sourceDecision, snapshot.Objects[ref.EvidenceID]) {
			return zero, episodeNotFound()
		}
	}
	expires := ownDecision.ExpiresAt
	if sourceDecision.ExpiresAt.Before(expires) {
		expires = sourceDecision.ExpiresAt
	}
	return episodeAccess{&authorizedAccess{store: s, decision: ownDecision}, &authorizedAccess{store: s, decision: sourceDecision}, expires}, nil
}

func episodeRequestFingerprint(principal string, selector *scopepolicy.Selector, operation string, request any) (string, error) {
	if !scopepolicy.Text(principal) || len(principal) > 256 || selector == nil {
		return "", domain.Invalid("episode actor and explicit selector are required")
	}
	canonical := *selector
	canonical.RelatedScopes = slices.Clone(selector.RelatedScopes)
	sort.Strings(canonical.RelatedScopes)
	return temporalFingerprint(struct {
		Principal, Operation string
		Selector             scopepolicy.Selector
		Request              any
	}{principal, operation, canonical, request}), nil
}

func (s *Store) episodeRetry(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, command, fingerprint string) (domain.EpisodeReceipt, bool, error) {
	var receipt domain.EpisodeReceipt
	var priorFingerprint string
	var recorded int64
	err := transaction.tx.QueryRowContext(ctx, "SELECT episode_id,revision,sequence,recorded_at,fingerprint FROM episode_commands WHERE principal=? AND command_id=?", principal, command).
		Scan(&receipt.EpisodeID, &receipt.Revision, &receipt.Sequence, &recorded, &priorFingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return receipt, false, nil
	}
	if err != nil {
		return receipt, false, err
	}
	m, err := loadEpisodeMetadata(ctx, transaction.tx, receipt.EpisodeID)
	if err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	access, err := s.episodeAuthority(ctx, transaction.tx, principal, selector, m, "write")
	if err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	if _, err = transaction.arm(access.expires); err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	if priorFingerprint != fingerprint {
		return domain.EpisodeReceipt{}, true, domain.Fail("conflict", "episode command has different input")
	}
	if err = transaction.close(); err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	if err = access.currentUsing(ctx, s.db); err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	if err = transaction.check(); err != nil {
		return domain.EpisodeReceipt{}, true, err
	}
	receipt.Version, receipt.RecordedAt = 1, time.UnixMicro(recorded).UTC()
	return receipt, true, nil
}

func (s *Store) finishEpisode(ctx context.Context, transaction *leaseTransaction, access episodeAccess, receipt domain.EpisodeReceipt) (domain.EpisodeReceipt, error) {
	var zero domain.EpisodeReceipt
	if err := episodeFault("before_commit"); err != nil {
		return zero, err
	}
	access = access.advanced()
	if err := access.currentUsing(ctx, transaction.tx); err != nil {
		return zero, transaction.contextError(err)
	}
	if err := transaction.commit(); err != nil {
		return zero, err
	}
	if err := episodeFault("after_commit"); err != nil {
		return zero, err
	}
	if err := transaction.close(); err != nil {
		return zero, err
	}
	if err := access.currentUsing(transaction.parent, s.db); err != nil {
		return zero, transaction.contextError(err)
	}
	if err := transaction.check(); err != nil {
		return zero, err
	}
	return receipt, nil
}

func (s *Store) CreateEpisode(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.EpisodeCreate, admit scopepolicy.Admission) (domain.EpisodeReceipt, error) {
	var zero domain.EpisodeReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete episode admission is required")
	}
	request, err := domain.NormalizeEpisodeCreate(request)
	if err != nil {
		return zero, err
	}
	fingerprint, err := episodeRequestFingerprint(principal, selector, "create", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	if receipt, found, err := s.episodeRetry(ctx, transaction, principal, selector, request.CommandID, fingerprint); found || err != nil {
		return receipt, err
	}
	rawMembers, _ := json.Marshal(request.Memberships)
	m := episodeMetadata{id: request.EpisodeID, memberships: string(rawMembers), roots: request.Header.Sources}
	access, err := s.episodeAuthority(ctx, transaction.tx, principal, selector, m, "write")
	if err != nil {
		return zero, err
	}
	work, err := transaction.arm(access.expires)
	if err != nil {
		return zero, err
	}
	var collision int
	if err = transaction.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM episodes WHERE episode_id=? UNION ALL SELECT 1 FROM evidence_records WHERE evidence_id=? UNION ALL SELECT 1 FROM assertions WHERE assertion_id=? UNION ALL SELECT 1 FROM atoms WHERE id=?)`, m.id, m.id, m.id, m.id).Scan(&collision); err != nil {
		return zero, err
	}
	if collision != 0 {
		return zero, episodeNotFound()
	}
	var creatorCount, totalCount int
	if err = transaction.tx.QueryRowContext(work, "SELECT count(*) FROM (SELECT 1 FROM episodes WHERE creator=? LIMIT ?)", principal, domain.MaxEpisodesPerCreator).Scan(&creatorCount); err != nil {
		return zero, err
	}
	if err = transaction.tx.QueryRowContext(work, "SELECT count(*) FROM (SELECT 1 FROM episodes LIMIT ?)", domain.MaxEpisodesPerStore).Scan(&totalCount); err != nil {
		return zero, err
	}
	if creatorCount >= domain.MaxEpisodesPerCreator || totalCount >= domain.MaxEpisodesPerStore {
		return zero, episodeSaturated()
	}
	now := episodeNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 {
		return zero, domain.Fail("not_available", "episode recorded clock is unavailable")
	}
	header, _ := json.Marshal(request.Header)
	receipt := domain.EpisodeReceipt{Version: 1, EpisodeID: m.id, Revision: 1, RecordedAt: now}
	candidate := struct {
		Request                domain.EpisodeCreate
		Receipt                domain.EpisodeReceipt
		Principal, Fingerprint string
		Bytes, SourceCount     int
		PolicyEpoch            int64
	}{request, receipt, principal, fingerprint, len(header), len(m.roots), access.own.decision.Epoch + 1}
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return zero, err
	}
	if err = access.currentUsing(work, transaction.tx); err != nil {
		return zero, transaction.contextError(err)
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO episodes VALUES(?,?,?,?,?,?)", m.id, principal, request.CommandID, string(rawMembers), string(header), now.UnixMicro()); err != nil {
		return zero, err
	}
	for _, ref := range m.roots {
		if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_sources VALUES(?,?,?,0)", m.id, ref.EvidenceID, ref.Version); err != nil {
			return zero, err
		}
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_commands VALUES(?,?,'create',?,?,?,?,?)", principal, request.CommandID, m.id, fingerprint, 1, 0, now.UnixMicro()); err != nil {
		return zero, err
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_heads VALUES(?,1,0,?,?,?)", m.id, len(m.roots), len(header), now.UnixMicro()); err != nil {
		return zero, err
	}
	return s.finishEpisode(work, transaction, access, receipt)
}

func (s *Store) AppendEpisode(ctx context.Context, principal string, selector *scopepolicy.Selector, request domain.EpisodeAppend, admit scopepolicy.Admission) (domain.EpisodeReceipt, error) {
	var zero domain.EpisodeReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete episode admission is required")
	}
	request, err := domain.NormalizeEpisodeAppend(request)
	if err != nil {
		return zero, err
	}
	fingerprint, err := episodeRequestFingerprint(principal, selector, "append", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.authority.Lock()
	defer s.authority.Unlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	if receipt, found, err := s.episodeRetry(ctx, transaction, principal, selector, request.CommandID, fingerprint); found || err != nil {
		return receipt, err
	}
	m, err := loadEpisodeMetadata(ctx, transaction.tx, request.EpisodeID)
	if err != nil {
		return zero, err
	}
	originalRoots := slices.Clone(m.roots)
	for _, ref := range request.Entry.Sources {
		if !slices.Contains(m.roots, ref) {
			m.roots = append(m.roots, ref)
		}
	}
	// Authorize even an oversized proposed closure before capacity disclosure.
	slices.SortFunc(m.roots, func(a, b domain.EpisodeReference) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	access, err := s.episodeAuthority(ctx, transaction.tx, principal, selector, m, "write")
	if err != nil {
		return zero, err
	}
	work, err := transaction.arm(access.expires)
	if err != nil {
		return zero, err
	}
	if request.ExpectedRevision != m.revision {
		return zero, domain.Fail("conflict", "episode revision changed")
	}
	entry, _ := json.Marshal(request.Entry)
	if m.entries >= domain.MaxEpisodeEntries || len(m.roots) > domain.MaxEpisodeSources || m.bytes+len(entry) > domain.MaxEpisodeBytes {
		return zero, episodeSaturated()
	}
	var duplicate int
	if err = transaction.tx.QueryRowContext(work, "SELECT EXISTS(SELECT 1 FROM episode_entries WHERE episode_id=? AND entry_id=?)", m.id, request.Entry.EntryID).Scan(&duplicate); err != nil {
		return zero, err
	}
	if duplicate != 0 {
		return zero, domain.Fail("conflict", "episode entry identity already exists")
	}
	now := episodeNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.UnixMicro() < m.recorded {
		return zero, domain.Fail("not_available", "episode recorded clock is unavailable")
	}
	receipt := domain.EpisodeReceipt{Version: 1, EpisodeID: m.id, Revision: m.revision + 1, Sequence: m.entries + 1, RecordedAt: now}
	candidate := struct {
		Request                             domain.EpisodeAppend
		Receipt                             domain.EpisodeReceipt
		Principal, Fingerprint, Memberships string
		Sources                             []domain.EpisodeReference
		Bytes, SourceCount                  int
		PolicyEpoch                         int64
	}{request, receipt, principal, fingerprint, m.memberships, m.roots, m.bytes + len(entry), len(m.roots), access.own.decision.Epoch + 1}
	if err = admitAuthorization(work, admit, candidate); err != nil {
		return zero, err
	}
	if err = access.currentUsing(work, transaction.tx); err != nil {
		return zero, transaction.contextError(err)
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_entries VALUES(?,?,?,?,?,?,?)", m.id, receipt.Sequence, request.Entry.EntryID, principal, request.CommandID, string(entry), now.UnixMicro()); err != nil {
		return zero, err
	}
	for _, ref := range request.Entry.Sources {
		if !slices.Contains(originalRoots, ref) {
			if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_sources VALUES(?,?,?,?)", m.id, ref.EvidenceID, ref.Version, receipt.Sequence); err != nil {
				return zero, err
			}
		}
		if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_entry_sources VALUES(?,?,?,?)", m.id, receipt.Sequence, ref.EvidenceID, ref.Version); err != nil {
			return zero, err
		}
	}
	if _, err = transaction.tx.ExecContext(work, "INSERT INTO episode_commands VALUES(?,?,'append',?,?,?,?,?)", principal, request.CommandID, m.id, fingerprint, receipt.Revision, receipt.Sequence, now.UnixMicro()); err != nil {
		return zero, err
	}
	result, err := transaction.tx.ExecContext(work, "UPDATE episode_heads SET revision=?,entry_count=?,source_count=?,payload_bytes=?,recorded_at=? WHERE episode_id=? AND revision=?", receipt.Revision, receipt.Sequence, len(m.roots), m.bytes+len(entry), now.UnixMicro(), m.id, m.revision)
	if err != nil {
		return zero, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return zero, soloIntegritySafeWorkError(ctx, err, domain.Fail("conflict", "episode revision changed"))
	}
	return s.finishEpisode(work, transaction, access, receipt)
}
