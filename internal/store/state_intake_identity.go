package store

import (
	"context"
	"database/sql"
	"regexp"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// No status, detail or raw envelope belongs in this retained identity.
type stateIntakeMetadata struct {
	Receipt, Project, Kind, Entity, Fingerprint, Principal string
	Sequence, Revision, Epoch                              int64
}

var stateEntityIdentifier = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func (m stateIntakeMetadata) valid() bool {
	return domain.ValidateID(m.Receipt) == nil && m.Sequence > 0 && m.Revision > 0 && m.Revision <= 1<<31-1 &&
		strings.HasPrefix(m.Project, "project:") && (domain.Scope{Mode: "project", ProjectID: strings.TrimPrefix(m.Project, "project:")}).Validate() == nil &&
		stateKind(m.Kind) && stateEntityIdentifier.MatchString(m.Entity) && validSHA256(m.Fingerprint) &&
		scopepolicy.Text(m.Principal) && len(m.Principal) <= 256 && m.Epoch > 0
}

// Validate the projection and both immutable parents using metadata only.
// Missing or rebound identities are storage failures, never confirmed seals.
func stateIntakeIdentity(ctx context.Context, q epochQuerier, receipt string) (stateIntakeMetadata, error) {
	var m stateIntakeMetadata
	m.Receipt = receipt
	var sequence, observed, admitted, outbox int64
	var event, fingerprint, authorityFingerprint, authorityProject string
	var effectSequence, effectRevision sql.NullInt64
	var effectProject, effectKind, effectEntity, effectFingerprint sql.NullString
	var delivered sql.NullInt64
	var outcome sql.NullString
	err := q.QueryRowContext(ctx, `SELECT m.sequence,m.project_scope,m.kind,m.entity_id,m.revision,m.fingerprint,
        a.principal,a.policy_epoch,e.rowid,e.event_type,e.fingerprint,a.fingerprint,a.project_scope,e.observed_at,a.admitted_at,o.sequence,
        f.sequence,f.project_scope,f.kind,f.entity_id,f.revision,f.fingerprint,o.delivered_at,f.outcome
        FROM state_intake_identities m JOIN intake_events e ON e.receipt_id=m.receipt_id
        JOIN state_authority a ON a.receipt_id=m.receipt_id
        JOIN intake_outbox o ON o.receipt_id=m.receipt_id AND o.consumer='state'
        LEFT JOIN state_effects f ON f.receipt_id=m.receipt_id WHERE m.receipt_id=?`, receipt).
		Scan(&m.Sequence, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Fingerprint, &m.Principal, &m.Epoch,
			&sequence, &event, &fingerprint, &authorityFingerprint, &authorityProject, &observed, &admitted, &outbox,
			&effectSequence, &effectProject, &effectKind, &effectEntity, &effectRevision, &effectFingerprint, &delivered, &outcome)
	if err != nil {
		if err == sql.ErrNoRows {
			return m, domain.Fail("not_available", "State intake identity is unavailable")
		}
		return m, err
	}
	// Compensation identities exist only for already committed accepted effects.
	// This metadata allowance never authenticates an inverse body: its reader
	// must prove the retained command/manifest after the erasure gates.
	compensation := event == "state.compensation/1" && effectSequence.Valid && delivered.Valid && delivered.Int64 > 0 && outcome.String == "accepted"
	if !m.valid() || m.Sequence != sequence || outbox != sequence || (event != "state.change/1" && !compensation) ||
		m.Fingerprint != fingerprint || authorityFingerprint != fingerprint || authorityProject != m.Project || admitted <= 0 || admitted != observed ||
		effectSequence.Valid && (effectSequence.Int64 != sequence || effectProject.String != m.Project ||
			effectKind.String != m.Kind || effectEntity.String != m.Entity || effectRevision.Int64 != m.Revision || effectFingerprint.String != fingerprint) {
		return m, domain.Fail("not_available", "State intake identity is unbound")
	}
	return m, authorizationContextError(ctx)
}

// Read one historical original at a time, before any schema45 DDL. A routine
// deletion receipt can recover identity only from its bound retained effect.
func validateStateIntakeIdentityMigration(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT e.rowid,e.receipt_id,e.event_type,e.fingerprint,e.envelope,e.payload_state,e.observed_at,
        a.principal,a.project_scope,a.policy_epoch,a.fingerprint,a.admitted_at,o.sequence,
        f.sequence,f.project_scope,f.kind,f.entity_id,f.revision,f.fingerprint,
        (SELECT count(*) FROM intake_outbox WHERE receipt_id=e.receipt_id AND delivered_at IS NULL),
        r.receipt_id,r.state_horizon,c.horizon_sequence
        FROM intake_events e LEFT JOIN state_authority a ON a.receipt_id=e.receipt_id
        LEFT JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state'
        LEFT JOIN state_effects f ON f.receipt_id=e.receipt_id
        LEFT JOIN source_retention_receipts r ON r.evidence_id=e.receipt_id AND r.operation='delete'
        LEFT JOIN state_retention_checkpoints c ON c.horizon_sequence=r.state_horizon
        WHERE e.event_type='state.change/1' OR a.receipt_id IS NOT NULL OR f.receipt_id IS NOT NULL ORDER BY e.rowid`)
	if err != nil {
		return err
	}
	defer rows.Close()
	invalid := func() error { return domain.Fail("incompatible_schema", "retained State intake identity is invalid") }
	for rows.Next() {
		var m stateIntakeMetadata
		var event, envelope, payloadState string
		var observed, pending int64
		var principal, project, authorityFingerprint sql.NullString
		var epoch, admitted, outbox, effectSequence, effectRevision, horizon, checkpoint sql.NullInt64
		var effectProject, effectKind, effectEntity, effectFingerprint, retentionReceipt sql.NullString
		if err = rows.Scan(&m.Sequence, &m.Receipt, &event, &m.Fingerprint, &envelope, &payloadState, &observed,
			&principal, &project, &epoch, &authorityFingerprint, &admitted, &outbox,
			&effectSequence, &effectProject, &effectKind, &effectEntity, &effectRevision, &effectFingerprint,
			&pending, &retentionReceipt, &horizon, &checkpoint); err != nil {
			return err
		}
		m.Principal, m.Project, m.Epoch = principal.String, project.String, epoch.Int64
		if event != "state.change/1" || authorityFingerprint.String != m.Fingerprint ||
			!admitted.Valid || admitted.Int64 != observed || observed <= 0 || !outbox.Valid || outbox.Int64 != m.Sequence || len(envelope) > 65536 {
			return invalid()
		}
		switch payloadState {
		case "original":
			parsed, parseErr := intake.Parse([]byte(envelope))
			change, changeErr := intake.StatePayload(parsed)
			if parseErr != nil || changeErr != nil || parsed.Fingerprint != m.Fingerprint ||
				parsed.ProjectScope() != m.Project || string(parsed.Canonical) != envelope {
				return invalid()
			}
			m.Kind, m.Entity, m.Revision = change.Kind, change.EntityID, change.Revision
		case "receipt":
			if !effectSequence.Valid || pending != 0 || !retentionReceipt.Valid || domain.ValidateID(retentionReceipt.String) != nil ||
				!horizon.Valid || horizon.Int64 < m.Sequence || !checkpoint.Valid || checkpoint.Int64 != horizon.Int64 ||
				envelope != `{"type":"quipu.source-retention-receipt/1","receipt_id":"`+retentionReceipt.String+`"}` {
				return invalid()
			}
			m.Kind, m.Entity, m.Revision = effectKind.String, effectEntity.String, effectRevision.Int64
		default:
			return invalid()
		}
		if !m.valid() || effectSequence.Valid && (effectSequence.Int64 != m.Sequence || effectProject.String != m.Project ||
			effectKind.String != m.Kind || effectEntity.String != m.Entity || effectRevision.Int64 != m.Revision || effectFingerprint.String != m.Fingerprint) {
			return invalid()
		}
	}
	return rows.Err()
}
