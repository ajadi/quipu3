package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DrainSoloMemoryPolicy completes only metadata-only work. Configured, available
// input belongs to the configured consumer and remains pending.
func (s *Store) DrainSoloMemoryPolicy(ctx context.Context, principal, project, receipt string, admission scopepolicy.Admission) (string, bool, error) {
	if principal == "" || project == "" || domain.ValidateID(receipt) != nil || admission == nil {
		return "", false, domain.Invalid("Solo memory drain requires trusted identity and WritePolicy")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var id, session, core, owner, scope, kind, binding, work string
	var epoch, admitted int64
	var row stateRow
	err = tx.QueryRowContext(ctx, `SELECT a.admission_id,a.session_id,s.core_id,s.principal,s.project_scope,s.binding_kind,s.binding_id,a.policy_epoch,a.admitted_at,e.rowid,e.event_type,e.fingerprint,e.observed_at,o.delivered_at,c.work_digest
	 FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id
	 JOIN intake_events e ON e.receipt_id=a.origin_id JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='memory_policy'
	 JOIN solo_session_consumers c ON c.admission_id=a.admission_id AND c.consumer='memory_policy' AND c.parent_consumer IS NULL
	 WHERE a.origin_kind='intake' AND a.origin_id=?`, receipt).Scan(&id, &session, &core, &owner, &scope, &kind, &binding, &epoch, &admitted, &row.sequence, &row.eventType, &row.fingerprint, &row.observed, &row.delivered, &work)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, domain.Fail("not_found", "Solo memory work is unavailable")
	}
	if err != nil {
		return "", false, err
	}
	if owner != principal || scope != project {
		return "", false, domain.Fail("policy_rejected", "Solo memory identity differs")
	}
	row.receipt = receipt
	origin := soloIntakeAdmission{id: session, principal: principal, binding: binding, kind: kind, selector: scopepolicy.Selector{CurrentProject: project}}
	if err = origin.recoverEnrollment(ctx, tx, intake.Receipt{ReceiptID: receipt, ObservedAt: time.UnixMicro(row.observed)}, row.fingerprint, nil); err != nil {
		return "", false, err
	}
	authority := func() error {
		if e := authorizationContextError(ctx); e != nil {
			return e
		}
		if e := s.soloStateClientAuthority(ctx, tx, row, time.Now().UTC()); e != nil {
			return e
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
		return nil
	}
	if err = authority(); err != nil {
		return "", false, err
	}
	var configured bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memory_ingest_bindings WHERE receipt_id=?)`, receipt).Scan(&configured); err != nil {
		return "", false, err
	}
	outcome := "not_configured"
	erased := false
	for _, target := range []string{"evidence", "state_effect"} {
		if e := erasureIdentityAvailable(ctx, tx, target, receipt); e != nil {
			if !erasureUnavailable(e) {
				return "", false, e
			}
			erased = true
		}
	}
	if !erased && row.eventType == "state.change/1" {
		identity, e := stateIntakeIdentity(ctx, tx, receipt)
		if e != nil {
			return "", false, e
		}
		if e = erasureStateAvailable(ctx, tx, identity.Project, identity.Kind, identity.Entity); e != nil {
			if !erasureUnavailable(e) {
				return "", false, e
			}
			erased = true
		}
	}
	if erased {
		outcome = "erased"
	}
	var payloadID string
	var completed int64
	err = tx.QueryRowContext(ctx, `SELECT result_payload_id,completed_at FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer='memory_policy' AND work_digest=?`, id, work).Scan(&payloadID, &completed)
	if err == nil {
		if completed < admitted || !row.delivered.Valid || row.delivered.Int64 != completed {
			return "", false, domain.Fail("integrity_failure", "Solo memory completion and delivery differ")
		}
		var retainedOutcome string
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(content,'$.value.outcome'),'') FROM solo_payloads WHERE payload_id=? AND payload_state='present'`, payloadID).Scan(&retainedOutcome); err != nil {
			return "", false, domain.Fail("integrity_failure", "Solo memory retained result is unavailable")
		}
		if retainedOutcome != "not_configured" && retainedOutcome != "erased" || retainedOutcome == "not_configured" && configured {
			return "", false, domain.Fail("integrity_failure", "Solo memory retained outcome is inconsistent")
		}
		result, e := newSoloSourcedPayload(core, principal, project, epoch, completed, map[string]any{"receipt_id": receipt, "sequence": row.sequence, "outcome": retainedOutcome, "erased": retainedOutcome == "erased"}, nil)
		if e != nil {
			return "", false, e
		}
		var matches bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payloads x JOIN solo_payload_seals ps ON ps.payload_id=x.payload_id
		 WHERE x.payload_id=? AND x.core_id=? AND x.principal=? AND x.project_scope=? AND x.policy_epoch=? AND x.admitted_at=?
		 AND x.payload_state='present' AND x.content=? AND x.content_digest=? AND ps.source_count=0 AND ps.sources_digest=?
		 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources WHERE payload_id=x.payload_id))`, payloadID, core, principal, project, epoch, completed, string(result.Content), result.Digest, result.SourcesDigest).Scan(&matches)
		if err != nil {
			return "", false, err
		}
		if !matches {
			return "", false, domain.Fail("integrity_failure", "Solo memory result binding is inconsistent")
		}
		if err = authority(); err != nil {
			return "", false, err
		}
		if erased {
			return "erased", false, nil
		}
		return retainedOutcome, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	var completionExists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_consumer_receipts WHERE admission_id=? AND consumer='memory_policy')`, id).Scan(&completionExists); err != nil {
		return "", false, err
	}
	if completionExists || row.delivered.Valid {
		return "", false, domain.Fail("integrity_failure", "Solo memory acknowledgement lacks matching completion")
	}
	if configured && !erased {
		return "", false, nil
	}
	now := time.Now().UTC().UnixMicro()
	if now < admitted {
		return "", false, domain.Fail("integrity_failure", "Solo completion predates admission")
	}
	result, err := newSoloSourcedPayload(core, principal, project, epoch, now, map[string]any{"receipt_id": receipt, "sequence": row.sequence, "outcome": outcome, "erased": erased}, nil)
	if err != nil {
		return "", false, err
	}
	if err = admitAuthorization(ctx, admission, result); err != nil {
		return "", false, err
	}
	if err = admitAuthorization(ctx, admission, map[string]any{"admission_id": id, "consumer": "memory_policy", "work_digest": work, "result_payload_id": result.ID, "completed_at": now, "receipt_id": receipt, "delivered_at": now}); err != nil {
		return "", false, err
	}
	if err = insertSoloPayload(ctx, tx, result); err != nil {
		return "", false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_session_consumer_receipts(admission_id,consumer,work_digest,result_payload_id,completed_at) VALUES(?,'memory_policy',?,?,?)`, id, work, result.ID, now); err != nil {
		return "", false, err
	}
	changed, err := tx.ExecContext(ctx, `UPDATE intake_outbox SET delivered_at=?,leased_until=NULL WHERE receipt_id=? AND consumer='memory_policy' AND delivered_at IS NULL`, now, receipt)
	if err != nil {
		return "", false, err
	}
	if n, e := changed.RowsAffected(); e != nil || n != 1 {
		return "", false, domain.Fail("integrity_failure", "Solo memory delivery changed")
	}
	if err = authority(); err != nil {
		return "", false, err
	}
	if err = tx.Commit(); err != nil {
		return "", false, err
	}
	return outcome, true, nil
}
