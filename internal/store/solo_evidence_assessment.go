package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverSoloAssertionEvidence is the owner's explain of an assertion target
// at its current version: the Evidence identity, claimed statement_kind,
// reported valid time and derived acquisition (evidenceAcquisition, with the
// caller as the attester). The Evidence is authorized for get under the policy
// fence (provenancePermission, as DeliverEvidenceOrigin does) before any
// member is read, and the fence holds through sink. Missing and unreadable
// notes are the same not_found.
func (s *Store) DeliverSoloAssertionEvidence(parent context.Context, principal string, selector *scopepolicy.Selector, assertionID string, sink func(domain.SoloAssertionEvidence) error) (retErr error) {
	if sink == nil || domain.ValidateSoloID(assertionID) != nil {
		return domain.Invalid("an assertion identity and sink are required")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	view := domain.SoloAssertionEvidence{AssertionID: assertionID}
	var scopes string
	err = tx.QueryRowContext(ctx, `SELECT a.current_version,v.evidence_id,e.memberships FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
	 JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE a.assertion_id=?`, assertionID).Scan(&view.Version, &view.EvidenceID, &scopes)
	if errors.Is(err, sql.ErrNoRows) {
		return provenanceNotFound()
	}
	if err != nil {
		return err
	}
	decision, err := s.provenancePermission(ctx, tx, principal, selector, view.EvidenceID, scopes, "get")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return provenanceNotFound()
	}
	expiry = decision.ExpiresAt
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	access := &authorizedAccess{store: s, decision: decision}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	valid, claimed, acquisition, found, err := evidenceAcquisition(ctx, tx, view.EvidenceID, principal)
	if err != nil {
		return err
	}
	if !found {
		return provenanceNotFound()
	}
	view.StatementKind, view.Acquisition = claimed, acquisition
	if valid.Valid {
		view.ValidAt = time.UnixMicro(valid.Int64).UTC().Format(reportedTimeLayout)
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(view); err != nil {
		return err
	}
	return access.currentUsing(ctx, tx)
}

// ResolveSoloAssertionEvidence returns, in order, the Evidence of the current
// version of each assertion, as the ID form of kind assertion resolves it
// (readSoloAssertionImage). It reads identities only; the caller has proved
// owner authority, and AcceptEvidenceAssessment then authorizes every
// resolved Evidence under its own fence. A missing assertion is not_found.
func (s *Store) ResolveSoloAssertionEvidence(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) == 0 || len(ids) > domain.MaxEvidenceAssessmentBasis+1 {
		return nil, domain.Invalid("invalid evidence assessment address")
	}
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return nil, err
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if err = domain.ValidateSoloID(id); err != nil {
			return nil, err
		}
		var evidence string
		err = tx.QueryRowContext(ctx, `SELECT v.evidence_id FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE a.assertion_id=?`, id).Scan(&evidence)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, knowledgeNotFound()
		}
		if err != nil {
			return nil, err
		}
		out = append(out, evidence)
	}
	return out, nil
}
