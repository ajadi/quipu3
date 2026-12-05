package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var selectionClockSeam func() time.Time
var selectionFaultSeam func(string) error

func selectionNow() time.Time {
	if selectionClockSeam != nil {
		return selectionClockSeam().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func selectionFault(phase string) error {
	if selectionFaultSeam != nil {
		return selectionFaultSeam(phase)
	}
	return nil
}

// Hashes are private binding metadata, never historical payload disclosure.
type selectionRow struct {
	OutputID        string `json:"output_id"`
	Actor           string `json:"actor"`
	CommandID       string `json:"command_id"`
	Fingerprint     string `json:"fingerprint"`
	KnowledgeID     string `json:"knowledge_id"`
	Revision        int    `json:"revision"`
	KnowledgeStatus string `json:"knowledge_status"`
	BodyHash        string `json:"body_hash"`
	SourcesHash     string `json:"sources_hash"`
	Members         string `json:"memberships"`
	MembersHash     string `json:"memberships_hash"`
	SourceRefs      string `json:"source_refs"`
	RefsHash        string `json:"refs_hash"`
	ConsumerClaim   string `json:"consumer_claim"`
	Recorded        int64  `json:"recorded_at"`
	BindingHash     string `json:"-"`
}

func (r selectionRow) binding() string {
	raw, err := json.Marshal(struct {
		Capability   string       `json:"capability"`
		Version      int          `json:"version"`
		Selection    string       `json:"selection"`
		Independence string       `json:"independence"`
		Row          selectionRow `json:"row"`
	}{"knowledge-selection/v1", 1, "selected", "unknown", r})
	if err != nil {
		return ""
	}
	return knowledgeHash(raw)
}

func selectionHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func selectionReferences(raw string) ([]domain.KnowledgeEvidenceReference, error) {
	if len(raw) == 0 || len(raw) > domain.MaxSelectionSourcesBytes {
		return nil, knowledgeNotFound()
	}
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	var refs []domain.KnowledgeEvidenceReference
	if decoder.Decode(&refs) != nil || decoder.Decode(&struct{}{}) != io.EOF || len(refs) < 1 || len(refs) > domain.MaxKnowledgeSources {
		return nil, knowledgeNotFound()
	}
	for i, ref := range refs {
		if domain.ValidateID(ref.AssertionID) != nil || domain.ValidateID(ref.EvidenceID) != nil || ref.Version < 1 || ref.Version > domain.MaxKnowledgeRevisions || ref.EvidenceVer != 1 ||
			!slices.Contains([]string{"substantive", "reference_only", "unknown"}, ref.Role) || i > 0 && refs[i-1].AssertionID >= ref.AssertionID {
			return nil, knowledgeNotFound()
		}
	}
	encoded, err := json.Marshal(refs)
	if err != nil || string(encoded) != raw {
		return nil, knowledgeNotFound()
	}
	return refs, nil
}

func (r selectionRow) validate() ([]domain.KnowledgeEvidenceReference, error) {
	_, err := domain.NormalizeKnowledgeSelection(domain.KnowledgeSelection{Version: 1, OutputID: r.OutputID, CommandID: r.CommandID, KnowledgeID: r.KnowledgeID, Revision: r.Revision, ConsumerClaim: r.ConsumerClaim})
	if err != nil || !scopepolicy.Text(r.Actor) || len(r.Actor) > 256 || !slices.Contains([]string{"proposed", "accepted"}, r.KnowledgeStatus) ||
		len(r.Members) > domain.MaxSelectionMembersBytes || !selectionHash(r.Fingerprint) || !selectionHash(r.BodyHash) || !selectionHash(r.SourcesHash) ||
		!selectionHash(r.MembersHash) || !selectionHash(r.RefsHash) || !selectionHash(r.BindingHash) ||
		knowledgeHash([]byte(r.Members)) != r.MembersHash || knowledgeHash([]byte(r.SourceRefs)) != r.RefsHash || r.binding() != r.BindingHash {
		return nil, knowledgeNotFound()
	}
	if _, err = knowledgeScopes(r.Members); err != nil {
		return nil, knowledgeNotFound()
	}
	when := time.UnixMicro(r.Recorded).UTC()
	if when.IsZero() || when.Year() < 1 || when.Year() > 9999 {
		return nil, knowledgeNotFound()
	}
	return selectionReferences(r.SourceRefs)
}

func (r selectionRow) receipt(refs []domain.KnowledgeEvidenceReference) domain.KnowledgeSelectionReceipt {
	return domain.KnowledgeSelectionReceipt{Version: 1, OutputID: r.OutputID, CommandID: r.CommandID, Actor: r.Actor, KnowledgeID: r.KnowledgeID,
		Revision: r.Revision, KnowledgeStatus: r.KnowledgeStatus, Selection: "selected", Independence: "unknown", ConsumerClaim: r.ConsumerClaim,
		Sources: refs, RecordedAt: time.UnixMicro(r.Recorded).UTC()}
}

const selectionColumns = `output_id,actor,command_id,fingerprint,knowledge_id,revision,knowledge_status,body_hash,sources_hash,memberships,memberships_hash,source_refs,refs_hash,binding_hash,consumer_claim,recorded_at`

func selectionLoad(ctx context.Context, tx *sql.Tx, actor, command string) (selectionRow, bool, error) {
	var r selectionRow
	err := tx.QueryRowContext(ctx, "SELECT "+selectionColumns+" FROM knowledge_selections WHERE actor=? AND command_id=?", actor, command).
		Scan(&r.OutputID, &r.Actor, &r.CommandID, &r.Fingerprint, &r.KnowledgeID, &r.Revision, &r.KnowledgeStatus, &r.BodyHash, &r.SourcesHash, &r.Members,
			&r.MembersHash, &r.SourceRefs, &r.RefsHash, &r.BindingHash, &r.ConsumerClaim, &r.Recorded)
	if current := supersessionContextCurrent(ctx); current != nil {
		return r, false, current
	}
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// Output GET+WRITE does not require WRITE on the unchanged Knowledge or sources.
func (s *Store) selectionAuthority(ctx context.Context, tx *sql.Tx, actor string, selector *scopepolicy.Selector, m knowledgeMetadata, output string) (access knowledgeAccess, retErr error) {
	defer func() { retErr = knowledgeFailure(ctx, ctx, access.expires, retErr) }()
	var err error
	access, err = s.knowledgeAuthority(ctx, tx, actor, selector, m, "get", false)
	if err != nil {
		return access, err
	}
	work, cancel := context.WithDeadline(ctx, access.expires)
	defer cancel()
	destination := m
	destination.id = output
	for _, operation := range []string{"get", "write"} {
		if err = invalidationAccessCurrent(work, tx, access); err != nil {
			return access, err
		}
		issued, err := s.knowledgeAuthority(work, tx, actor, selector, destination, operation, false)
		if err != nil {
			return access, err
		}
		invalidationMergeAccess(&access, issued)
		work, cancel = context.WithDeadline(work, access.expires)
		defer cancel()
	}
	for _, info := range m.sources {
		if err = invalidationAccessCurrent(work, tx, access); err != nil {
			return access, err
		}
		_, issued, err := s.invalidationSourceAccess(work, tx, actor, selector, info.ref)
		if err != nil {
			return access, err
		}
		invalidationMergeAccess(&access, issued)
		work, cancel = context.WithDeadline(work, access.expires)
		defer cancel()
	}
	return access, invalidationAccessCurrent(work, tx, access)
}

func selectionCoreBinding(r selectionRow, m knowledgeMetadata, refs []domain.KnowledgeEvidenceReference) bool {
	return r.KnowledgeID == m.id && r.Revision == m.revision && r.KnowledgeStatus == m.status && r.BodyHash == m.bodyHash && r.SourcesHash == m.sourcesHash &&
		r.Members == m.members && r.MembersHash == m.membersHash && r.Recorded >= m.recorded && slices.Equal(refs, knowledgeSourceViews(m))
}

func (s *Store) selectionRetry(ctx context.Context, transaction *leaseTransaction, actor string, selector *scopepolicy.Selector, command, fingerprint string) (_ domain.KnowledgeSelectionReceipt, found bool, retErr error) {
	var zero domain.KnowledgeSelectionReceipt
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(transaction.parent, ctx, expiry, retErr) }()
	r, found, err := selectionLoad(ctx, transaction.tx, actor, command)
	if !found || err != nil {
		return zero, found, err
	}
	// The complete header is proved before it supplies an object identity/grant.
	refs, err := r.validate()
	if err != nil {
		return zero, true, err
	}
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, r.KnowledgeID, r.Revision)
	if err != nil || !selectionCoreBinding(r, m, refs) {
		return zero, true, knowledgeNotFound()
	}
	access, err := s.selectionAuthority(ctx, transaction.tx, actor, selector, m, r.OutputID)
	if err != nil {
		return zero, true, err
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return zero, true, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, true, err
	}
	if r.Fingerprint != fingerprint {
		return zero, true, domain.Fail("conflict", "Knowledge selection command changed")
	}
	if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
		return zero, true, err
	}
	if err = transaction.close(); err != nil {
		return zero, true, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, true, err
	}
	return r.receipt(refs), true, nil
}

func (s *Store) RecordKnowledgeSelection(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.KnowledgeSelection, admit scopepolicy.Admission) (_ domain.KnowledgeSelectionReceipt, retErr error) {
	var zero domain.KnowledgeSelectionReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete Knowledge selection admission is required")
	}
	request, err := domain.NormalizeKnowledgeSelection(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "record_knowledge_selection", request)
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
	if receipt, found, err := s.selectionRetry(ctx, transaction, actor, selector, request.CommandID, fingerprint); found || err != nil {
		return receipt, err
	}
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, request.KnowledgeID, request.Revision)
	if err != nil {
		return zero, err
	}
	access, err := s.selectionAuthority(ctx, transaction.tx, actor, selector, m, request.OutputID)
	if err != nil {
		return zero, err
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if m.revision != m.head || !knowledgeSourcesCurrent(m) {
		return zero, domain.Fail("conflict", "Knowledge selection basis changed")
	}
	return s.persistSelection(work, transaction, access, actor, request, m, intent, fingerprint, admit)
}

func (s *Store) persistSelection(work context.Context, transaction *leaseTransaction, access knowledgeAccess, actor string, request domain.KnowledgeSelection, m knowledgeMetadata, intent []byte, fingerprint string, admit scopepolicy.Admission) (domain.KnowledgeSelectionReceipt, error) {
	var zero domain.KnowledgeSelectionReceipt
	var collision bool
	err := transaction.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM knowledge_selections WHERE output_id=?1 UNION ALL SELECT 1 FROM atoms WHERE id=?1
	 UNION ALL SELECT 1 FROM evidence_records WHERE evidence_id=?1 UNION ALL SELECT 1 FROM assertions WHERE assertion_id=?1
	 UNION ALL SELECT 1 FROM episodes WHERE episode_id=?1 UNION ALL SELECT 1 FROM temporal_assertions WHERE timeline_id=?1 UNION ALL SELECT 1 FROM knowledge_records WHERE knowledge_id=?1)`, request.OutputID).Scan(&collision)
	if err != nil {
		return zero, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if collision {
		return zero, knowledgeNotFound()
	}
	var ownCount, allCount int
	err = transaction.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM knowledge_selections WHERE actor=?),(SELECT count(*) FROM knowledge_selections)`, actor).Scan(&ownCount, &allCount)
	if err != nil {
		return zero, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if ownCount >= domain.MaxSelectionsPerActor || allCount >= domain.MaxSelectionsPerStore {
		return zero, domain.Fail("not_available", "Knowledge selection capacity is unavailable")
	}
	now := selectionNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.UnixMicro() < m.recorded {
		return zero, domain.Fail("not_available", "Knowledge selection recorded clock is unavailable")
	}
	refs := knowledgeSourceViews(m)
	encoded, err := json.Marshal(refs)
	if err != nil || len(encoded) > domain.MaxSelectionSourcesBytes || len(m.members) > domain.MaxSelectionMembersBytes {
		return zero, domain.Fail("not_available", "Knowledge selection witness budget is unavailable")
	}
	r := selectionRow{OutputID: request.OutputID, Actor: actor, CommandID: request.CommandID, Fingerprint: fingerprint, KnowledgeID: m.id,
		Revision: m.revision, KnowledgeStatus: m.status, BodyHash: m.bodyHash, SourcesHash: m.sourcesHash, Members: m.members, MembersHash: m.membersHash,
		SourceRefs: string(encoded), RefsHash: knowledgeHash(encoded), ConsumerClaim: request.ConsumerClaim, Recorded: now.UnixMicro()}
	r.BindingHash = r.binding()
	receipt := r.receipt(refs)
	candidate := struct {
		Capability  string                           `json:"capability"`
		Intent      json.RawMessage                  `json:"intent"`
		Receipt     domain.KnowledgeSelectionReceipt `json:"receipt"`
		Metadata    selectionRow                     `json:"metadata"`
		BindingHash string                           `json:"binding_hash"`
	}{"knowledge-selection/v1", json.RawMessage(intent), receipt, r, r.BindingHash}
	raw, err := json.Marshal(candidate)
	if err != nil || len(raw) > domain.MaxKnowledgeOutput {
		return zero, domain.Fail("not_available", "Knowledge selection admission envelope is unavailable")
	}
	for _, input := range []json.RawMessage{intent, raw} {
		if err = admitAuthorization(work, admit, input); err != nil {
			return zero, transaction.contextError(err)
		}
		if err = access.current(work, transaction.tx, transaction); err != nil {
			return zero, err
		}
	}
	if err = knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
		return zero, err
	}
	var head int
	if err = transaction.tx.QueryRowContext(work, "SELECT revision FROM knowledge_heads WHERE knowledge_id=?", m.id).Scan(&head); err != nil {
		return zero, transaction.contextError(err)
	}
	if head != m.head {
		return zero, domain.Fail("conflict", "Knowledge selection basis changed")
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	_, err = transaction.tx.ExecContext(work, "INSERT INTO knowledge_selections ("+selectionColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		r.OutputID, r.Actor, r.CommandID, r.Fingerprint, r.KnowledgeID, r.Revision, r.KnowledgeStatus, r.BodyHash, r.SourcesHash, r.Members, r.MembersHash,
		r.SourceRefs, r.RefsHash, r.BindingHash, r.ConsumerClaim, r.Recorded)
	if err != nil {
		return zero, transaction.contextError(err)
	}
	if err = selectionFault("before_commit"); err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err = transaction.commit(); err != nil {
		return zero, err
	}
	if err = selectionFault("after_commit"); err != nil {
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
