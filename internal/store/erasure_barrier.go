package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// Both object and membership enumeration use this filter: retaining a denied
// membership must not recreate a permission for an erased atom.
const erasureAtomAvailableSQL = ` AND NOT EXISTS(SELECT 1 FROM erasure_atom_roots r WHERE r.atom_id=a.id)
	AND NOT EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind='atom' AND x.object_id=a.id)
	AND NOT EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='atom' AND r.target_id=a.id)`

const erasureMaintenanceAvailableSQL = ` AND NOT EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind='maintenance_job' AND x.object_id=maintenance_jobs.job_id)`

const erasureMaintenanceJoinedAvailableSQL = ` AND NOT EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind='maintenance_job' AND x.object_id=j.job_id)`

// Filter before the queue limit, using identity metadata only. A sealed prefix
// must neither hydrate content nor prevent unrelated work from being claimed.
// Callers still validate a selected State identity before reading its body.
const erasureIntakeAvailableSQL = `
    AND NOT EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind IN ('evidence','source','state_effect') AND x.object_id=e.receipt_id)
    AND NOT EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.source_receipt_id=e.receipt_id)
    AND NOT EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=e.receipt_id)
    AND NOT EXISTS(SELECT 1 FROM assertion_versions v WHERE v.evidence_id=e.receipt_id AND (
        EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.assertion_id=v.assertion_id)
        OR EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=v.assertion_id)
        OR EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind='assertion' AND x.object_id=v.assertion_id)))
    AND NOT EXISTS(SELECT 1 FROM state_intake_identities m JOIN state_intake_identities sealed
        ON sealed.project_scope=m.project_scope AND sealed.kind=m.kind AND sealed.entity_id=m.entity_id
        WHERE m.receipt_id=e.receipt_id AND (
            EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind IN ('state_effect','evidence','source') AND x.object_id=sealed.receipt_id)
            OR EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.source_receipt_id=sealed.receipt_id)
            OR EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=sealed.receipt_id)))`

// Erasure is permanent for a typed identity, including all of its revisions.
// Check only sealed metadata, before reading content or admitting a new write.
// Discovery and exact erasure retries intentionally do not use this barrier.
func erasureIdentityAvailable(ctx context.Context, q epochQuerier, kind, id string) error {
	if err := erasureRestoreAvailable(ctx, q); err != nil {
		return err
	}
	if err := authorizationContextError(ctx); err != nil {
		return err
	}
	query := `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind=?1 AND object_id=?2)`
	switch kind {
	case "procedure":
		query += ` OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='procedure' AND target_id=?2)`
	case "working_context":
		query += ` OR EXISTS(SELECT 1 FROM erasure_working_context_roots WHERE context_id=?2)
		OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='working_context' AND target_id=?2)`
	case "atom":
		query += ` OR EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=?2)
		OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='atom' AND target_id=?2)`
	case "assertion":
		query += ` OR EXISTS(SELECT 1 FROM erasure_source_roots WHERE assertion_id=?2)
		OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=?2)`
	case "evidence":
		query += ` OR EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=?2)
			OR EXISTS(SELECT 1 FROM erasure_restore_roots WHERE target_kind='source_root' AND target_id=?2)
			OR EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind='source' AND object_id=?2)
			OR EXISTS(SELECT 1 FROM assertion_versions v WHERE v.evidence_id=?2 AND (
				EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.assertion_id=v.assertion_id)
				OR EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=v.assertion_id)
				OR EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind='assertion' AND x.object_id=v.assertion_id)))`
	}
	var denied bool
	err := q.QueryRowContext(ctx, query, kind, id).Scan(&denied)
	if current := authorizationContextError(ctx); current != nil {
		return current
	}
	if err != nil {
		return err
	}
	if denied {
		return domain.Fail("not_found", "memory identity is unavailable")
	}
	return nil
}

// State cannot fall back to an older revision of a sealed entity. The effect
// metadata also covers entities without a current projection or retained view.
func erasureStateAvailable(ctx context.Context, q epochQuerier, project, kind, entity string) error {
	if err := erasureRestoreAvailable(ctx, q); err != nil {
		return err
	}
	if err := authorizationContextError(ctx); err != nil {
		return err
	}
	var denied bool
	err := q.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind IN ('state_projection','state_view') AND object_id=?1)
		OR EXISTS(SELECT 1 FROM state_intake_identities e WHERE e.project_scope=?2 AND e.kind=?3 AND e.entity_id=?4 AND (
			EXISTS(SELECT 1 FROM erasure_objects x WHERE x.object_kind IN ('state_effect','evidence','source') AND x.object_id=e.receipt_id)
			OR EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.source_receipt_id=e.receipt_id)
			OR EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=e.receipt_id)))`,
		erasureStateID(project, kind, entity), project, kind, entity).Scan(&denied)
	if current := authorizationContextError(ctx); current != nil {
		return current
	}
	if err != nil {
		return err
	}
	if denied {
		return domain.Fail("not_found", "memory identity is unavailable")
	}
	return nil
}

// Only a confirmed seal can be skipped. Cancellation and database failures
// must still stop processing or replay.
func erasureUnavailable(err error) bool {
	var failure *domain.Error
	return errors.As(err, &failure) && failure.Code == "not_found"
}

// A retry, correction or causally linked event must not read or repopulate a
// sealed source. This runs before memory-policy admission and durable inserts.
func erasureIntakePreflight(ctx context.Context, tx *sql.Tx, source string, p intake.Parsed) error {
	if p.Envelope.EventType == "state.change/1" {
		change, err := intake.StatePayload(p)
		if err != nil {
			return err
		}
		if err = erasureStateAvailable(ctx, tx, p.ProjectScope(), change.Kind, change.EntityID); err != nil {
			return err
		}
	}
	events := []string{p.Envelope.EventID}
	if p.Envelope.CausationID != "" {
		events = append(events, p.Envelope.CausationID)
	}
	if p.Envelope.EventType == "client.note/2" && len(p.Envelope.Payload) != 0 {
		var correction struct {
			CorrectsEventID string `json:"corrects_event_id"`
		}
		if err := json.Unmarshal(p.Envelope.Payload, &correction); err != nil {
			return err
		}
		if correction.CorrectsEventID != "" {
			events = append(events, correction.CorrectsEventID)
		}
	}
	for _, event := range events {
		var evidence string
		err := tx.QueryRowContext(ctx, `SELECT receipt_id FROM intake_events WHERE source_namespace=? AND event_id=?`, source, event).Scan(&evidence)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if err = erasureIdentityAvailable(ctx, tx, "evidence", evidence); err != nil {
			return err
		}
	}
	return authorizationContextError(ctx)
}
