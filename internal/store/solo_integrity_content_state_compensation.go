package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

// Reuse the authenticated command/history proof only after bounding its entire
// dependency set. Retained prefixes remain unavailable in this first slice.
type soloIntegrityStateCompensationCursor struct {
	intake      *soloIntegrityIntakeCursor
	sequence    int64
	phase       int
	historyLast int64
	view        StateView
	digest      string
	failure     error
}

var soloIntegrityCompensationTables = []string{
	"intake_events", "intake_outbox", "state_effects", "state_authority", "state_intake_identities",
	"state_checkpoint", "state_retention_checkpoints", "state_retention_views", "evidence_records", "client_attribution",
	"solo_commands", "solo_previews", "solo_preview_seals", "solo_command_initial_steps", "solo_preview_effects",
	"solo_command_steps", "solo_compensation_receipts", "solo_support_barriers", "solo_payloads", "solo_payload_sources",
	"solo_payload_seals", "solo_targets", "solo_session_effects",
}

func beginSoloIntegrityStateCompensation(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, seq int64) (*soloIntegrityStateCompensationCursor, error) {
	if atoms == nil || atoms.store == nil || seq < 1 {
		return nil, stateRetentionUnavailable()
	}
	i, err := atoms.store.beginSoloIntegrityContentIntake(ctx, atoms)
	if err != nil {
		return nil, err
	}
	_, horizon, err := stateCheckpoint(ctx, atoms.lease.tx)
	if err != nil || horizon != 0 {
		return nil, soloIntegritySafeWorkError(ctx, err, stateRetentionUnavailable())
	}
	return &soloIntegrityStateCompensationCursor{intake: i, sequence: seq}, nil
}

func (c *soloIntegrityStateCompensationCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.intake == nil {
		return false, stateRetentionUnavailable()
	}
	if c.failure != nil {
		return false, c.failure
	}
	defer func() {
		if err != nil {
			c.failure = c.intake.guard.reject(soloIntegrityWorkError(ctx, err))
			err = c.failure
			done = false
		}
	}()
	g := c.intake.guard
	work := ctx
	if err = c.intake.fence(work); err != nil {
		return false, err
	}
	if c.phase < len(soloIntegrityCompensationTables) {
		if err = c.bound(work, soloIntegrityCompensationTables[c.phase]); err != nil {
			return false, err
		}
		c.phase++
	} else if c.phase == len(soloIntegrityCompensationTables) {
		var complete bool
		complete, err = c.authorizeHistory(work)
		if err != nil {
			return false, err
		}
		if complete {
			c.phase++
		}
	} else if c.digest == "" {
		work = withSoloStateReadAuthority(work, g.store, g.lease.tx, g.owner, func(expiry time.Time) error {
			return g.lease.narrowExpiry(expiry)

		}, "get", "history")
		if err = c.replay(work); err != nil {
			return false, err
		}
	}
	if err = c.intake.fence(work); err != nil {
		return false, err
	}
	return c.digest != "", nil
}

// Shared replay may hydrate earlier images. Authorize their evidence closure
// one metadata row per step before any compensation or historical body is read.
func (c *soloIntegrityStateCompensationCursor) authorizeHistory(ctx context.Context) (bool, error) {
	g := c.intake.guard
	var sequence int64
	var receipt, scopes string
	err := g.lease.tx.QueryRowContext(ctx, `SELECT rowid,receipt_id,scopes FROM intake_events WHERE rowid>? AND rowid<=? AND event_type IN ('state.change/1','state.compensation/1') ORDER BY rowid LIMIT 1`, c.historyLast, c.sequence).Scan(&sequence, &receipt, &scopes)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var valid bool
	err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e JOIN evidence_records r ON r.evidence_id=e.receipt_id WHERE e.rowid=? AND e.payload_state='original' AND r.evidence_version=1 AND r.trusted_source=e.source_namespace AND r.memberships=e.scopes AND r.occurred_at=e.occurred_at AND r.observed_at=e.observed_at `+erasureIntakeAvailableSQL+`)`, sequence).Scan(&valid)
	if err != nil {
		return false, err
	}
	if !valid || domain.ValidateSoloID(receipt) != nil {
		return false, stateRetentionUnavailable()
	}
	if err = c.intake.authority(ctx, receipt, scopes); err != nil {
		return false, err
	}
	c.historyLast = sequence
	return false, nil
}

// Each call reads scalar sizes for at most 64 rows before any body is selected.
func (c *soloIntegrityStateCompensationCursor) bound(ctx context.Context, table string) error {
	tx := c.intake.guard.lease.tx
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
		return err
	}
	if count > 64 {
		return stateRetentionUnavailable()
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return err
	}
	var lengths []string
	columns := 0
	for rows.Next() {
		var cid, notnull, pk int
		var name, kind string
		var def sql.NullString
		if err = rows.Scan(&cid, &name, &kind, &notnull, &def, &pk); err != nil {
			break
		}
		columns++
		if kind == "TEXT" || kind == "BLOB" {
			q := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
			lengths = append(lengths, `coalesce(length(CAST(`+q+` AS BLOB)),0)`)
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	if columns == 0 {
		return stateRetentionUnavailable()
	}
	if len(lengths) == 0 {
		return nil
	}
	var bytes int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(`+strings.Join(lengths, "+")+`),0) FROM `+table).Scan(&bytes); err != nil {
		return err
	}
	if bytes > 65536 {
		return stateRetentionUnavailable()
	}
	return nil
}

func (c *soloIntegrityStateCompensationCursor) replay(ctx context.Context) error {
	g := c.intake.guard
	var valid bool
	err := g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e JOIN evidence_records r ON r.evidence_id=e.receipt_id WHERE e.rowid=? AND e.event_type='state.compensation/1' AND e.payload_state='original' AND length(CAST(e.receipt_id AS BLOB))=36 AND length(CAST(e.event_id AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(e.fingerprint AS BLOB))=64 AND length(CAST(e.envelope AS BLOB)) BETWEEN 2 AND 65536 AND e.observed_at>0 AND r.evidence_version=1 AND r.trusted_source=e.source_namespace AND r.memberships=e.scopes AND r.occurred_at=e.occurred_at AND r.observed_at=e.observed_at AND (SELECT count(*) FROM intake_outbox o WHERE o.receipt_id=e.receipt_id)=2 `+erasureIntakeAvailableSQL+`)`, c.sequence).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return stateRetentionUnavailable()
	}
	var receipt, scopes, fingerprint, eventID string
	var occurred, observed int64
	var correlation, causation sql.NullString
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT receipt_id,scopes,fingerprint,event_id,occurred_at,observed_at,correlation_id,causation_id FROM intake_events WHERE rowid=?`, c.sequence).Scan(&receipt, &scopes, &fingerprint, &eventID, &occurred, &observed, &correlation, &causation); err != nil {
		return err
	}
	if domain.ValidateSoloID(receipt) != nil || !validSHA256(fingerprint) {
		return stateRetentionUnavailable()
	}
	if err = c.intake.authority(ctx, receipt, scopes); err != nil {
		return err
	}
	if err = soloStateCompensationReadPreflight(ctx, g.lease.tx, receipt); err != nil {
		return err
	}
	if err = c.intake.fence(ctx); err != nil {
		return err
	}
	var body string
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=?`, c.sequence).Scan(&body); err != nil {
		return err
	}
	parsed, err := intake.Parse([]byte(body))
	if err != nil {
		return err
	}
	if parsed.Fingerprint != fingerprint || parsed.Envelope.EventID != eventID || parsed.Envelope.EventType != "state.compensation/1" || parsed.OccurredAt.UnixMicro() != occurred || parsed.Envelope.CorrelationID != correlation.String || parsed.Envelope.CausationID != causation.String {
		return stateRetentionUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT ?=json_array(?)`, scopes, parsed.ProjectScope()).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return stateRetentionUnavailable()
	}
	if causation.Valid {
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e JOIN intake_events prior ON prior.source_namespace=e.source_namespace AND prior.event_id=e.causation_id AND prior.rowid<e.rowid WHERE e.rowid=?)`, c.sequence).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return stateRetentionUnavailable()
		}
	}
	v, err := soloStateCompensationReplay(ctx, g.lease.tx, parsed, receipt, c.sequence, observed, nil)
	if err != nil {
		return err
	}
	if err = c.intake.fence(ctx); err != nil {
		return err
	}
	proof, err := json.Marshal([]any{"solo-state-compensation/v1", g.core, g.schema.Digest, g.owner.epoch, c.sequence, receipt, fingerprint, soloDigest([]byte(body)), v})
	if err != nil {
		return err
	}
	c.view, c.digest = v, soloDigest(proof)
	return nil
}

func (c *soloIntegrityStateCompensationCursor) Finalize(ctx context.Context) (StateView, string, error) {
	if c == nil || c.intake == nil || c.failure != nil || c.digest == "" {
		return StateView{}, "", stateRetentionUnavailable()
	}
	if err := c.intake.fence(ctx); err != nil {
		return StateView{}, "", err
	}
	return c.view, c.digest, nil
}
