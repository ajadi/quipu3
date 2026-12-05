package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// reportedEvidenceMembers fills the optional Evidence members of a reported
// note item whose head already passed membership and both operations:
//
//   - valid_at, the time at which the reported fact holds where the reporter
//     stated it (client.note/2 valid_at, SOLO-02); a note that did not state
//     one has none: unknown stays unknown;
//   - acquisition, derived by domain.DeriveAcquisition from the owner's
//     EvidenceAssessment of exactly this Evidence (only a stored row that
//     passes its own binding proof and was recorded by the note's owner
//     counts), the authenticated source that admitted it and the reporter's
//     claimed statement_kind. Nothing is invented for evidence admitted
//     before assessments could be recorded.
func reportedEvidenceMembers(ctx context.Context, tx *sql.Tx, head reportedNoteHead, item *reportedItem) error {
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT owner_principal FROM client_attribution WHERE receipt_id=?`, head.evidence).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	valid, _, acquisition, found, err := evidenceAcquisition(ctx, tx, head.evidence, owner)
	if err != nil || !found {
		return err
	}
	if valid.Valid {
		item.ValidAt = time.UnixMicro(valid.Int64).UTC().Format(reportedTimeLayout)
	}
	item.Acquisition = &acquisition
	return nil
}

// evidenceAcquisition reads the reported valid time and claimed kind of one
// Evidence and derives its acquisition path. Only an EvidenceAssessment of
// exactly this Evidence, recorded by attester and passing its own binding
// proof, counts as an owner attestation. found is false without the Evidence.
func evidenceAcquisition(ctx context.Context, tx *sql.Tx, evidence, attester string) (valid sql.NullInt64, claimed string, acquisition domain.Acquisition, found bool, err error) {
	var source string
	err = tx.QueryRowContext(ctx, `SELECT valid_at,trusted_source,statement_kind FROM evidence_records WHERE evidence_id=?`, evidence).Scan(&valid, &source, &claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return valid, claimed, acquisition, false, nil
	}
	if err != nil {
		return valid, claimed, acquisition, false, err
	}
	assessment, basis := "", 0
	row, ok, err := evidenceAssessmentLoad(ctx, tx, "evidence_id=?", evidence)
	if err != nil {
		return valid, claimed, acquisition, false, err
	}
	if ok && row.Actor == attester && row.EvidenceVersion == 1 {
		if q, proofErr := row.validate(); proofErr == nil {
			assessment, basis = q.Kind, len(q.IndependentOf)
		}
	}
	return valid, claimed, domain.DeriveAcquisition(assessment, basis, ValidIntakeNamespace(source), claimed), true, nil
}
