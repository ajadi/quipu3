package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// AdmitReportedIntake opts the separate server into Evidence-only note handling.
// The base Core and Solo session intake retain their enrolled consumers.
func (s *Store) AdmitReportedIntake(ctx context.Context, token string, p intake.Parsed, now time.Time, admission scopepolicy.Admission) (intake.Receipt, error) {
	if p.Envelope.EventType == "client.note/1" {
		return intake.Receipt{}, domain.Invalid("client.note/1 is not searchable in reported notes; use client.note/2 with payload.statement_kind")
	}
	return s.admitClientIntake(ctx, token, p, now, admission, true)
}

// Unbound, attributed reports have two terminal consumer decisions: the event
// cannot change State, and its reported Evidence is already projected. Never
// consume a bound memory/session task, a redacted source or another owner's work.
const reportedNoteFrom = ` FROM intake_events e
 JOIN client_attribution c ON c.receipt_id=e.receipt_id
 JOIN client_grants g ON g.grant_id=c.grant_id AND g.owner_principal=c.owner_principal
    AND g.project_scope=c.project_scope AND g.client_id=c.client_id
 WHERE e.event_type='client.note/2' AND e.payload_state='original'
 AND e.source_namespace='client:'||c.grant_id AND c.action='intake'
 AND c.owner_principal=? AND c.project_scope=? AND e.scopes=json_array(c.project_scope)
 AND c.admitted_at=e.observed_at AND c.policy_epoch=g.policy_epoch AND c.policy_revision=g.policy_revision
 AND c.grant_revision<=g.revision AND g.issued_at<=e.observed_at AND e.observed_at<g.valid_until
 AND NOT EXISTS(SELECT 1 FROM memory_ingest_bindings WHERE receipt_id=e.receipt_id)
 AND NOT EXISTS(SELECT 1 FROM solo_session_admissions WHERE origin_kind='intake' AND origin_id=e.receipt_id)
 AND NOT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=e.receipt_id)
 ` + erasureIntakeAvailableSQL

func finishReportedNote(ctx context.Context, tx *sql.Tx, id, owner, project string, at time.Time, admit scopepolicy.Admission) error {
	var envelope, fingerprint, eventID, actor, kind string
	var occurred int64
	err := tx.QueryRowContext(ctx, `SELECT e.envelope,e.fingerprint,e.event_id,e.occurred_at,
		(SELECT claimed_actor FROM evidence_records WHERE evidence_id=e.receipt_id),
		(SELECT statement_kind FROM evidence_records WHERE evidence_id=e.receipt_id)`+
		reportedNoteFrom+` AND e.receipt_id=? AND length(CAST(e.envelope AS BLOB)) BETWEEN 2 AND 65536
		AND EXISTS(SELECT 1 FROM evidence_records r JOIN assertion_versions v ON v.evidence_id=r.evidence_id
		 JOIN assertions a ON a.assertion_id=v.assertion_id WHERE r.evidence_id=e.receipt_id
		 AND r.trusted_source=e.source_namespace AND a.source_namespace=e.source_namespace
		 AND r.memberships=e.scopes AND r.observed_at=e.observed_at AND r.occurred_at=e.occurred_at
		 AND r.evidence_version=1 AND v.version<=a.current_version)
		AND (SELECT count(*) FROM intake_outbox o WHERE o.receipt_id=e.receipt_id AND o.sequence=e.rowid)=2`,
		owner, project, id).Scan(&envelope, &fingerprint, &eventID, &occurred, &actor, &kind)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Fail("integrity_failure", "reported note has no verified Evidence and consumer binding")
		}
		return err
	}
	p, err := intake.Parse([]byte(envelope))
	if err != nil || p.Fingerprint != fingerprint || p.ProjectScope() != project || p.Envelope.EventType != "client.note/2" || p.Envelope.EventID != eventID || p.OccurredAt.UnixMicro() != occurred {
		return domain.Fail("integrity_failure", "reported note fingerprint or project differs")
	}
	var payload struct {
		StatementKind string `json:"statement_kind"`
	}
	canonicalActor, err := json.Marshal(p.Envelope.Actor)
	if err != nil || actor != string(canonicalActor) || json.Unmarshal(p.Envelope.Payload, &payload) != nil || kind != payload.StatementKind {
		return domain.Fail("integrity_failure", "reported note Evidence differs from the admitted note")
	}
	for _, disposition := range []struct{ consumer, outcome string }{{"state", "ignored_non_state"}, {"memory_policy", "reported_evidence_only"}} {
		candidate := map[string]any{"receipt_id": id, "fingerprint": fingerprint, "consumer": disposition.consumer,
			"outcome": disposition.outcome, "project": project, "owner": owner, "completed_at": at.UnixMicro()}
		if err = admitAuthorization(ctx, admit, candidate); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE intake_outbox SET delivered_at=?,leased_until=NULL,note_disposition=?
			WHERE receipt_id=? AND consumer=? AND delivered_at IS NULL`, at.UnixMicro(), disposition.outcome, id, disposition.consumer); err != nil {
			return err
		}
	}
	return nil
}

// FinishOlderReportedNotes checks at most 32 pending positions under one
// transaction. A scan resumes by rowid; terminal rows remain idempotent on
// restart. A consumer with a live lease retains the work until that lease ends.
func (s *Store) FinishOlderReportedNotes(ctx context.Context, owner, project string, after int64, exported func(string) (bool, error), admit scopepolicy.Admission) (next int64, revisit time.Time, err error) {
	if exported == nil {
		return 0, revisit, domain.Invalid("reported note backfill requires an installation grant witness")
	}
	if err = s.VerifyLocalOwner(owner); err != nil {
		return
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return
	}
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, revisit, err
	}
	defer tx.Rollback()
	// Each queue can use its (consumer,delivered_at,sequence) index. A restart
	// with a large, fully completed history reads no historical payloads.
	const pending = `WITH state_pending AS (SELECT sequence FROM intake_outbox
		WHERE consumer='state' AND delivered_at IS NULL AND sequence>?1 ORDER BY sequence LIMIT 32),
		memory_pending AS (SELECT sequence FROM intake_outbox
		WHERE consumer='memory_policy' AND delivered_at IS NULL AND sequence>?1 ORDER BY sequence LIMIT 32),
		batch AS (SELECT sequence FROM state_pending UNION SELECT sequence FROM memory_pending ORDER BY sequence LIMIT 32) `
	if err = tx.QueryRowContext(ctx, pending+`SELECT coalesce(max(sequence),0) FROM batch`, after).Scan(&next); err != nil || next == 0 {
		return
	}
	rows, err := tx.QueryContext(ctx, pending+`SELECT e.receipt_id,c.grant_id,(SELECT coalesce(max(leased_until),0)
		FROM intake_outbox o WHERE o.receipt_id=e.receipt_id AND delivered_at IS NULL)`+
		reportedNoteFrom+` AND e.rowid IN (SELECT sequence FROM batch) ORDER BY e.rowid`, after, owner, project)
	if err != nil {
		return 0, revisit, err
	}
	var ids []string
	verified := make(map[string]bool)
	now := time.Now().UTC()
	for rows.Next() {
		var id, grant string
		var until int64
		if err = rows.Scan(&id, &grant, &until); err != nil {
			rows.Close()
			return 0, revisit, err
		}
		known, checked := verified[grant]
		if !checked {
			known, err = exported(grant)
			if err != nil {
				rows.Close()
				return 0, revisit, err
			}
			verified[grant] = known
		}
		if !known {
			continue
		}
		leaseEnd := time.UnixMicro(until)
		if leaseEnd.After(now) {
			if revisit.IsZero() || leaseEnd.Before(revisit) {
				revisit = leaseEnd
			}
			continue
		}
		ids = append(ids, id)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, revisit, err
	}
	if len(ids) == 0 {
		return next, revisit, tx.Commit()
	}
	// Resolving a historical attribution is not permission to reopen its
	// content. Check the owner's current project WRITE and per-Evidence GET
	// before hydration; the authority gate and transaction hold the epoch.
	write, _, err := s.clientScope(ctx, tx, owner, project, "intake", time.Now().UTC())
	if err != nil {
		return 0, revisit, err
	}
	until := write.ExpiresAt
	scopes, err := json.Marshal([]string{project})
	if err != nil {
		return 0, revisit, err
	}
	selector := scopepolicy.Selector{CurrentProject: project, Consumer: "reported-note-maintenance"}
	for _, id := range ids {
		access, err := s.provenancePermission(ctx, tx, owner, &selector, id, string(scopes), "get")
		if err != nil {
			return 0, revisit, err
		}
		if access.ExpiresAt.Before(until) {
			until = access.ExpiresAt
		}
		if !time.Now().Before(until) {
			return 0, revisit, domain.Fail("policy_rejected", "reported note maintenance authority expired")
		}
		if err = finishReportedNote(ctx, tx, id, owner, project, now, admit); err != nil {
			return 0, revisit, err
		}
	}
	if !time.Now().Before(until) {
		return 0, revisit, domain.Fail("policy_rejected", "reported note maintenance authority expired")
	}
	return next, revisit, tx.Commit()
}
