package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const stateFreshness = 24 * time.Hour

// stateCommitSeam exercises the projection/effect/ack/checkpoint durability edge.
var stateCommitSeam func(string)

type StateStep = intake.StateStep
type StateView = intake.StateView

func stateTransition(kind, previous, next string) bool {
	if previous == "" {
		switch kind {
		case "project":
			return next == "active"
		case "task", "hypothesis":
			return next == "open"
		case "execution":
			return next == "queued"
		case "endpoint":
			return next == "online" || next == "degraded" || next == "offline"
		}
		return false
	}
	if previous == next {
		switch previous {
		case "closed", "completed", "cancelled", "succeeded", "failed", "supported", "refuted", "inconclusive":
			return false
		}
		return true
	}
	switch kind {
	case "project":
		return previous == "active" && (next == "paused" || next == "closed") || previous == "paused" && (next == "active" || next == "closed")
	case "task":
		return previous == "open" && (next == "running" || next == "blocked" || next == "completed" || next == "cancelled") ||
			previous == "running" && (next == "blocked" || next == "completed" || next == "cancelled") ||
			previous == "blocked" && (next == "open" || next == "running" || next == "cancelled")
	case "execution":
		return previous == "queued" && (next == "running" || next == "cancelled") || previous == "running" && (next == "succeeded" || next == "failed" || next == "cancelled")
	case "endpoint":
		return previous != next
	case "hypothesis":
		return previous == "open" && (next == "supported" || next == "refuted" || next == "inconclusive")
	}
	return false
}

type stateRow struct {
	sequence                                  int64
	receipt, eventType, envelope, fingerprint string
	observed                                  int64
	delivered                                 sql.NullInt64
}

func stateCheckpoint(ctx context.Context, tx *sql.Tx) (int64, int64, error) {
	var cursor, horizon int64
	err := tx.QueryRowContext(ctx, "SELECT sequence,horizon_sequence FROM state_checkpoint WHERE singleton=1").Scan(&cursor, &horizon)
	if err != nil || cursor < horizon || horizon < 0 {
		return 0, 0, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "state checkpoint is unavailable"))
	}
	return cursor, horizon, nil
}

func stateAuthority(ctx context.Context, tx *sql.Tx, s *Store, principal, project, operation string, now time.Time) (bool, error) {
	access, err := stateAccess(ctx, tx, s, principal, project, operation, now)
	return access != nil, err
}

func stateAccess(ctx context.Context, tx *sql.Tx, s *Store, principal, project, operation string, now time.Time) (*authorizedAccess, error) {
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	base := snapshot
	base.Objects = map[string]scopepolicy.Object{}
	bound := false
	for _, binding := range base.Policy.Bindings {
		if binding.Principal == principal {
			if binding.Resolution == "ambiguous" {
				return nil, domain.Fail("not_available", "state identity binding is ambiguous")
			}
			bound = binding.Resolution == "bound"
		}
	}
	if !bound {
		return nil, nil
	}
	decision, err := soloResolve(ctx, base, soloVariantProvenanceBase(s), principal, &scopepolicy.Selector{CurrentProject: project, Consumer: "state"}, operation, now.UTC(), false)
	if err != nil {
		return nil, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "state policy decision is unavailable"))
	}
	_, granted := decision.Grants[project]
	if !granted {
		return nil, nil
	}
	if operation == "write" {
		if err = decision.InitialMemberships([]string{project}); err != nil {
			return nil, nil
		}
	}
	return &authorizedAccess{store: s, decision: decision}, nil
}

func stateOutcome(change intake.StateChange, current StateView) string {
	if current.Revision == 0 {
		if change.Revision != 1 {
			return "out_of_order"
		}
		if !stateTransition(change.Kind, "", change.Status) {
			return "conflict"
		}
		return "accepted"
	}
	if change.Revision < current.Revision {
		return "stale"
	}
	if change.Revision == current.Revision {
		if change.Status == current.Status && change.Detail == current.Detail {
			return "stale"
		}
		return "conflict"
	}
	if change.Revision != current.Revision+1 {
		return "out_of_order"
	}
	if !stateTransition(change.Kind, current.Status, change.Status) {
		return "conflict"
	}
	return "accepted"
}

// ProcessNextState consumes exactly the next admitted sequence. It ignores
// delivery leases and commits effect, projection, acknowledgement and cursor together.
// The admission callback must check the complete durable candidate before SQL.
func (s *Store) ProcessNextState(ctx context.Context, now time.Time, admission scopepolicy.Admission) (StateStep, error) {
	return s.ProcessNextStateAs(ctx, "", now, admission)
}

// ProcessNextStateAs binds compensation reads to the current trusted worker.
func (s *Store) ProcessNextStateAs(ctx context.Context, worker string, now time.Time, admission scopepolicy.Admission) (StateStep, error) {
	var step StateStep
	if admission == nil {
		return step, domain.Invalid("state processing requires WritePolicy")
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return step, err
	}
	defer transaction.close()
	tx := transaction.tx
	cursor, _, err := stateCheckpoint(ctx, tx)
	if err != nil {
		return step, err
	}
	var r stateRow
	err = tx.QueryRowContext(ctx, `SELECT e.rowid,e.receipt_id,e.event_type,e.fingerprint,e.observed_at,o.delivered_at
		FROM intake_events e JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state' WHERE e.rowid=?`, cursor+1).
		Scan(&r.sequence, &r.receipt, &r.eventType, &r.fingerprint, &r.observed, &r.delivered)
	if errors.Is(err, sql.ErrNoRows) {
		var later int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM intake_events WHERE rowid>?", cursor).Scan(&later); err != nil {
			return step, err
		}
		if later != 0 {
			return step, domain.Fail("not_available", "state intake sequence has a gap")
		}
		return step, nil
	}
	if err != nil {
		return step, err
	}
	step = StateStep{Sequence: r.sequence, ReceiptID: r.receipt, Outcome: "ignored"}
	sealed := false
	for _, kind := range []string{"evidence", "state_effect"} {
		if err = erasureIdentityAvailable(ctx, tx, kind, r.receipt); err != nil {
			if !erasureUnavailable(err) {
				return StateStep{}, err
			}
			sealed = true
			break
		}
	}
	var identity stateIntakeMetadata
	if !sealed && r.eventType == "state.change/1" {
		identity, err = stateIntakeIdentity(ctx, tx, r.receipt)
		if err != nil {
			return StateStep{}, err
		}
		if err = erasureStateAvailable(ctx, tx, identity.Project, identity.Kind, identity.Entity); err != nil {
			if !erasureUnavailable(err) {
				return StateStep{}, err
			}
			sealed = true
		}
	}
	if sealed {
		// Progress over sealed input without hydrating it or creating a new
		// effect. WritePolicy still admits the acknowledgement and cursor.
		candidate, _ := json.Marshal(struct {
			Action         string `json:"action"`
			Receipt        string `json:"receipt"`
			Sequence       int64  `json:"sequence"`
			PreviousCursor int64  `json:"previous_cursor"`
			AcknowledgedAt int64  `json:"acknowledged_at"`
		}{"acknowledge_erased_state_event", r.receipt, r.sequence, cursor, now.UTC().UnixMicro()})
		if err = admission(ctx, candidate); err != nil {
			return StateStep{}, err
		}
	} else if r.eventType == "state.change/1" || !r.delivered.Valid {
		if err = tx.QueryRowContext(ctx, "SELECT envelope FROM intake_events WHERE rowid=?", r.sequence).Scan(&r.envelope); err != nil {
			return StateStep{}, err
		}
	}
	var initiallyAuthorized bool
	var markerPrincipal, markerProject string
	var soloBefore soloStateImage
	if !sealed && r.eventType == "state.change/1" {
		if r.delivered.Valid {
			return StateStep{}, domain.Fail("not_available", "state event was acknowledged without an effect")
		}
		markerPrincipal, markerProject = identity.Principal, identity.Project
		p, parseErr := intake.Parse([]byte(r.envelope))
		if parseErr != nil || p.Fingerprint != r.fingerprint || p.ProjectScope() != markerProject {
			return StateStep{}, domain.Fail("not_available", "state event integrity failed")
		}
		change, parseErr := intake.StatePayload(p)
		if parseErr != nil || change.Kind != identity.Kind || change.EntityID != identity.Entity || change.Revision != identity.Revision {
			return StateStep{}, domain.Fail("not_available", "state payload is unavailable")
		}
		writeAccess, authorityErr := stateAccess(ctx, tx, s, markerPrincipal, markerProject, "write", now)
		allowed := writeAccess != nil
		if authorityErr != nil {
			return StateStep{}, authorityErr
		}
		initiallyAuthorized = allowed
		step.Outcome = "unauthorized"
		if allowed {
			ctx, err = transaction.arm(writeAccess.decision.ExpiresAt)
			if err != nil {
				return StateStep{}, err
			}
			var current StateView
			err = tx.QueryRowContext(ctx, `SELECT revision,status,detail,source_sequence,updated_at FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, markerProject, change.Kind, change.EntityID).
				Scan(&current.Revision, &current.Status, &current.Detail, &current.SourceSequence, &soloBefore.UpdatedAt)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return StateStep{}, err
			}
			// An inverse-to-absence retains a canonical projection head without
			// status/detail. Enrollment preserves that head without inventing a
			// present state image for a later ordinary transition.
			soloBefore.Present = err == nil && current.Status != ""
			soloBefore.Revision, soloBefore.Status, soloBefore.Detail, soloBefore.Sequence = int64(current.Revision), current.Status, current.Detail, current.SourceSequence
			if !soloBefore.Present && soloBefore.Revision > 0 {
				proofContext := withSoloStateReadAuthority(ctx, s, tx, soloIntakeAdmission{principal: worker, kind: "local", selector: scopepolicy.Selector{CurrentProject: markerProject, Consumer: "state"}}, transaction.narrowExpiry)
				proved, proofErr := readStateView(proofContext, tx, markerProject, change.Kind, change.EntityID, cursor, now, func() error { return soloIntegrityContextError(ctx) })
				if proofErr != nil || proved.Availability != "absent" || soloStateViewImage(proved) != soloBefore {
					return StateStep{}, domain.Fail("not_available", "state absence head is unavailable")
				}
			}
			step.Outcome = stateOutcome(change, current)
		}
		candidate, _ := json.Marshal(struct {
			Receipt   string          `json:"receipt"`
			Principal string          `json:"principal"`
			Project   string          `json:"project"`
			Envelope  json.RawMessage `json:"envelope"`
			Outcome   string          `json:"outcome"`
		}{r.receipt, markerPrincipal, markerProject, json.RawMessage(r.envelope), step.Outcome})
		if err = admission(ctx, candidate); err != nil {
			return StateStep{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO state_effects(sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at) VALUES(?,?,?,?,?,?,?,?,?)`, r.sequence, r.receipt, markerProject, change.Kind, change.EntityID, change.Revision, step.Outcome, r.fingerprint, now.UTC().UnixMicro()); err != nil {
			return StateStep{}, err
		}
		if step.Outcome == "accepted" {
			_, err = tx.ExecContext(ctx, `INSERT INTO state_projection(project_scope,kind,entity_id,revision,status,detail,source_sequence,updated_at) VALUES(?,?,?,?,?,?,?,?)
				ON CONFLICT(project_scope,kind,entity_id) DO UPDATE SET revision=excluded.revision,status=excluded.status,detail=excluded.detail,source_sequence=excluded.source_sequence,updated_at=excluded.updated_at`, markerProject, change.Kind, change.EntityID, change.Revision, change.Status, change.Detail, r.sequence, r.observed)
			if err != nil {
				return StateStep{}, err
			}
		}
	} else if !sealed && !r.delivered.Valid {
		// Ordinary activity has no state meaning, but its sequence is durable.
		if err = admission(ctx, json.RawMessage(r.envelope)); err != nil {
			return StateStep{}, err
		}
	}
	if err = s.completeSoloState(ctx, tx, r, step, soloBefore, sealed, now, admission); err != nil {
		return StateStep{}, err
	}
	if !r.delivered.Valid {
		if _, err = tx.ExecContext(ctx, "UPDATE intake_outbox SET delivered_at=?,leased_until=NULL WHERE receipt_id=? AND consumer='state' AND delivered_at IS NULL", now.UTC().UnixMicro(), r.receipt); err != nil {
			return StateStep{}, err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE state_checkpoint SET sequence=?,updated_at=? WHERE singleton=1 AND sequence=?", r.sequence, now.UTC().UnixMicro(), cursor); err != nil {
		return StateStep{}, err
	}
	if stateCommitSeam != nil {
		stateCommitSeam("before")
	}
	if err = s.soloStateClientAuthority(ctx, tx, r, time.Now().UTC()); err != nil {
		return StateStep{}, err
	}
	if initiallyAuthorized {
		allowed, e := stateAuthority(ctx, tx, s, markerPrincipal, markerProject, "write", time.Now().UTC())
		if e != nil {
			return StateStep{}, e
		}
		if !allowed {
			return StateStep{}, domain.Fail("policy_rejected", "state processing grant expired")
		}
	}
	if step.Outcome == "accepted" {
		var enrolled bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_session_admissions WHERE origin_kind='intake' AND origin_id=?)`, r.receipt).Scan(&enrolled); err != nil {
			return StateStep{}, err
		}
		if enrolled {
			allowed, e := stateAuthority(ctx, tx, s, markerPrincipal, markerProject, "get", time.Now().UTC())
			if e != nil {
				return StateStep{}, e
			}
			if !allowed {
				return StateStep{}, domain.Fail("policy_rejected", "Solo state image read grant expired")
			}
		}
	}
	if err = soloIntegrityContextError(ctx); err != nil {
		return StateStep{}, err
	}
	if transaction.ctx != nil {
		err = transaction.commit()
	} else {
		err = tx.Commit()
	}
	if err != nil {
		return StateStep{}, err
	}
	if stateCommitSeam != nil {
		stateCommitSeam("after")
	}
	if transaction.ctx != nil {
		if err = transaction.check(); err != nil {
			return StateStep{}, err
		}
	}
	return step, nil
}

// DeliverState serializes under the authority fence. A historical sequence is
// inclusive; zero selects the processed head. The sink must finish publication
// before it returns, so revocation cannot race a queued result.
func (s *Store) DeliverState(parent context.Context, principal, project, kind, entityID string, sequence int64, now time.Time, sink func(StateView) error) (retErr error) {
	if !scopepolicy.Text(principal) || !scopepolicy.Text(project) || !scopepolicy.Text(entityID) || !stateKind(kind) || sequence < 0 || sink == nil {
		return domain.Invalid("valid state selector, principal and sink are required")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	workContext := ctx
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, workContext, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	tx := transaction.tx
	access, err := stateAccess(ctx, tx, s, principal, project, "get", now)
	if err != nil {
		return err
	}
	if access == nil {
		return domain.Fail("policy_rejected", "state read requires project grant")
	}
	expiry = access.decision.ExpiresAt
	ctx, err = transaction.arm(expiry)
	if err != nil {
		return err
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	ctx = withSoloStateReadAuthority(ctx, s, tx, soloIntakeAdmission{principal: principal, kind: "local", selector: scopepolicy.Selector{CurrentProject: project, Consumer: "state"}}, func(v time.Time) error { expiry = soloWithdrawalMinimum(expiry, v); return transaction.narrowExpiry(v) })
	view, err := readStateView(ctx, tx, project, kind, entityID, sequence, now, transaction.check)
	if err != nil {
		return err
	}
	// The issued lease constrains protected reads and synchronous publication.
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(view); err != nil {
		return err
	}
	if err = transaction.close(); err != nil {
		return err
	}
	return transaction.check()
}

func stateKind(kind string) bool {
	switch kind {
	case "project", "task", "execution", "endpoint", "hypothesis":
		return true
	}
	return false
}

// RebuildState uses an authorized checkpoint and the contiguous retained suffix.
// Recorded denials are never redecided against today's grants.
func (s *Store) RebuildState(parent context.Context, principal string, admission scopepolicy.Admission) (_ int, retErr error) {
	if admission == nil {
		return 0, domain.Invalid("state rebuild requires WritePolicy")
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	workContext := ctx
	var expiry time.Time
	defer func() {
		retErr = knowledgeFailure(parent, workContext, expiry, retErr)
		s.recordAuthorizationDenial(retErr)
	}()
	s.authority.Lock()
	defer s.authority.Unlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return 0, err
	}
	defer transaction.close()
	cursor, horizon, err := stateCheckpoint(ctx, transaction.tx)
	if err != nil {
		return 0, err
	}
	access, err := s.stateRetentionAuthority(ctx, transaction.tx, principal, cursor)
	if err != nil {
		return 0, err
	}
	// Without a State project there is no protected State body or projection to rewrite.
	if len(access.decisions) == 0 {
		var count int
		if err = transaction.tx.QueryRowContext(ctx, "SELECT count(*) FROM state_projection").Scan(&count); err != nil {
			return 0, err
		}
		if count != 0 || horizon != 0 {
			return 0, stateRetentionUnavailable()
		}
		if _, err = stateRetentionReplay(ctx, transaction.tx, cursor, horizon, map[stateKey]StateView{}); err != nil {
			return 0, err
		}
		if err = admission(ctx, []byte(fmt.Sprintf(`{"state_rebuild":0,"checkpoint":%d,"horizon":0}`, cursor))); err != nil {
			return 0, err
		}
		if err = transaction.close(); err != nil {
			return 0, err
		}
		return 0, soloIntegrityContextError(ctx)
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return 0, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return 0, err
	}
	work = withSoloStateReadAuthority(work, s, transaction.tx, soloIntakeAdmission{principal: principal, kind: "local", selector: scopepolicy.Selector{Consumer: "state"}}, func(v time.Time) error { expiry = soloWithdrawalMinimum(expiry, v); return transaction.narrowExpiry(v) })
	views, err := stateRetentionLoad(work, transaction.tx, horizon, "")
	if err != nil {
		return 0, err
	}
	views, err = stateRetentionReplay(work, transaction.tx, cursor, horizon, views)
	if err != nil {
		return 0, err
	}
	ordered := stateRetentionOrdered(views)
	contentBytes := 0
	for _, view := range ordered {
		candidate, _ := json.Marshal(view)
		contentBytes += len(candidate)
		if contentBytes > domain.MaxContentBytes {
			return 0, stateRetentionUnavailable()
		}
		if err = admission(work, candidate); err != nil {
			return 0, err
		}
	}
	if err = admission(work, []byte(fmt.Sprintf(`{"state_rebuild":%d,"checkpoint":%d,"horizon":%d}`, len(ordered), cursor, horizon))); err != nil {
		return 0, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return 0, err
	}
	if _, err = transaction.tx.ExecContext(work, "DELETE FROM state_projection"); err != nil {
		return 0, err
	}
	for _, view := range ordered {
		if _, err = transaction.tx.ExecContext(work, `INSERT INTO state_projection(project_scope,kind,entity_id,revision,status,detail,source_sequence,updated_at) VALUES(?,?,?,?,?,?,?,?)`, view.ProjectScope, view.Kind, view.EntityID, view.Revision, view.Status, view.Detail, view.SourceSequence, view.ObservedAt.UnixMicro()); err != nil {
			return 0, err
		}
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return 0, err
	}
	if err = transaction.commit(); err != nil {
		return 0, err
	}
	if err = transaction.close(); err != nil {
		return 0, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return 0, err
	}
	return len(ordered), nil
}

// readStateView shares a lease-bound snapshot; callers own the authority fence.
func readStateView(ctx context.Context, tx *sql.Tx, project, kind, entityID string, sequence int64, now time.Time, check func() error) (StateView, error) {
	if err := erasureStateAvailable(ctx, tx, project, kind, entityID); err != nil {
		return StateView{}, err
	}
	cursor, horizon, err := stateCheckpoint(ctx, tx)
	if err != nil {
		return StateView{}, err
	}
	if sequence == 0 {
		sequence = cursor
	}
	if sequence < horizon || sequence > cursor {
		return StateView{}, domain.Fail("not_available", "state sequence is outside the retained processed horizon")
	}
	var maximum sql.NullInt64
	if err = tx.QueryRowContext(ctx, "SELECT max(rowid) FROM intake_events").Scan(&maximum); err != nil {
		return StateView{}, err
	}
	if cursor > 0 && (!maximum.Valid || maximum.Int64 < cursor) {
		return StateView{}, domain.Fail("not_available", "state checkpoint exceeds retained events")
	}
	seed, err := stateRetentionLoad(ctx, tx, horizon, project)
	if err != nil {
		return StateView{}, err
	}
	view, checkpointed := seed[stateKey{project, kind, entityID}]
	if !checkpointed {
		view = StateView{Availability: "unknown", ProjectScope: project, Kind: kind, EntityID: entityID}
	}
	var envelope, fingerprint, receipt string
	var observed int64
	if err = check(); err != nil {
		return StateView{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT e.fingerprint,e.receipt_id,e.observed_at,x.revision,x.sequence
		FROM state_effects x JOIN intake_events e ON e.rowid=x.sequence
		WHERE x.project_scope=? AND x.kind=? AND x.entity_id=? AND x.outcome='accepted' AND x.sequence>? AND x.sequence<=?
		ORDER BY x.sequence DESC LIMIT 1`, project, kind, entityID, horizon, sequence).
		Scan(&fingerprint, &receipt, &observed, &view.Revision, &view.SourceSequence)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return StateView{}, err
	}
	if err == nil {
		// A logical receipt barrier must prevent hydration even before physical GC.
		for _, namespace := range []string{"evidence", "state_effect"} {
			if e := erasureIdentityAvailable(ctx, tx, namespace, receipt); e != nil {
				return StateView{}, e
			}
		}
		if err = check(); err != nil {
			return StateView{}, err
		}
		var sourceEvent string
		if err = tx.QueryRowContext(ctx, "SELECT event_type FROM intake_events WHERE rowid=?", view.SourceSequence).Scan(&sourceEvent); err != nil {
			return StateView{}, err
		}
		if sourceEvent == "state.compensation/1" {
			if err = soloStateCompensationReadPreflight(ctx, tx, receipt); err != nil {
				return StateView{}, err
			}
		}
		if err = tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=? AND receipt_id=?`, view.SourceSequence, receipt).Scan(&envelope); err != nil {
			return StateView{}, soloIntegritySafeWorkError(ctx, err, domain.Fail("not_available", "accepted state event unavailable"))
		}
		parsed, e := intake.Parse([]byte(envelope))
		if e != nil || parsed.Fingerprint != fingerprint || parsed.ProjectScope() != project {
			return StateView{}, soloIntegritySafeWorkError(ctx, e, domain.Fail("not_available", "accepted state event integrity failed"))
		}
		if parsed.Envelope.EventType == "state.compensation/1" {
			proved, proofErr := soloStateCompensationReplay(ctx, tx, parsed, receipt, view.SourceSequence, observed, nil)
			if proofErr != nil || proved.ProjectScope != project || proved.Kind != kind || proved.EntityID != entityID || proved.Revision != view.Revision {
				return StateView{}, domain.Fail("not_available", "accepted state compensation proof is unavailable")
			}
			view = proved
		} else {
			change, e := intake.StatePayload(parsed)
			if e != nil || change.Kind != kind || change.EntityID != entityID || change.Revision != view.Revision {
				return StateView{}, soloIntegritySafeWorkError(ctx, e, domain.Fail("not_available", "accepted state payload does not match effect"))
			}
			view.Status, view.Detail, view.ObservedAt = change.Status, change.Detail, time.UnixMicro(observed).UTC()
			view.Availability = "current"
		}
	}
	if err == nil || checkpointed {
		if view.Availability != "absent" && !now.Before(view.ObservedAt.Add(stateFreshness)) {
			view.Availability = "stale"
		}
		if sequence == cursor {
			var projection StateView
			e := tx.QueryRowContext(ctx, `SELECT revision,status,detail,source_sequence FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, project, kind, entityID).
				Scan(&projection.Revision, &projection.Status, &projection.Detail, &projection.SourceSequence)
			if e != nil || projection.Revision != view.Revision || projection.Status != view.Status || projection.Detail != view.Detail || projection.SourceSequence != view.SourceSequence {
				return StateView{}, soloIntegritySafeWorkError(ctx, e, domain.Fail("not_available", "state projection disagrees with recorded effect"))
			}
		}
	} else if sequence == cursor {
		var projectionCount int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?", project, kind, entityID).Scan(&projectionCount); err != nil {
			return StateView{}, err
		}
		if projectionCount != 0 {
			return StateView{}, domain.Fail("not_available", "state projection has no accepted effect")
		}
	}
	return view, nil
}
