package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// Logical State coverage only: retained original envelopes and erased sources
// require another authenticated proof. This is not physical-byte authority.
type soloIntegrityContentState struct {
	Core, Schema, AtomSources, Digest string
	Epoch, Events, Checkpoints, Views int64
}
type soloIntegrityStateCursor struct {
	intake                     *soloIntegrityIntakeCursor
	phase                      int
	last                       int64
	events, checkpoints, views int64
	canonical                  map[stateKey]StateView
	history                    map[stateKey][]StateView
	historyCount, historyBytes int
	checkpointProof            *soloIntegrityStateCheckpoint
	projectionLast             int64
	replayedThrough            int64
	projectionSeen             map[stateKey]bool
	compensation               *soloIntegrityStateCompensationCursor
	// Supported erased first transitions; their projection must be the sealed
	// redacted copy. No removed envelope is replayed (erased-state-effect/v1).
	erasedStates map[stateKey]soloIntegrityErasedState
	erasedSeen   map[stateKey]bool
	erased       int64
}

// Bound the complete dependency set before shared replay can read any body.
// Compensation requires a separate authenticated and bounded retained proof.
var soloIntegrityStateTables = []string{
	"state_authority", "state_intake_identities", "state_effects", "state_projection",
	"state_checkpoint", "state_retention_checkpoints", "state_retention_views",
	"intake_events", "intake_outbox", "client_attribution",
}

func (s *Store) beginSoloIntegrityContentState(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegrityStateCursor, error) {
	c, err := s.beginSoloIntegrityContentIntake(ctx, atoms)
	if err != nil {
		return nil, err
	}
	c.guard.digest = sha256.New()
	if err = c.guard.encode([]any{"solo-content-state/v2", c.sources, c.guard.owner.principal, c.guard.owner.binding, c.guard.owner.kind, c.guard.owner.selector}); err != nil {
		return nil, c.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return &soloIntegrityStateCursor{intake: c, canonical: map[stateKey]StateView{}, history: map[stateKey][]StateView{}}, nil
}
func (c *soloIntegrityStateCursor) readContext(ctx context.Context) context.Context {
	g := c.intake.guard
	return withSoloStateReadAuthority(ctx, g.store, g.lease.tx, g.owner, func(expiry time.Time) error {
		return g.lease.narrowExpiry(expiry)

	}, "get", "history")
}
func (c *soloIntegrityStateCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.intake == nil {
		return false, stateRetentionUnavailable()
	}
	g := c.intake.guard
	defer func() {
		if err != nil {
			done = false
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.intake.fence(work); err != nil {
		return false, err
	}
	if c.phase < len(soloIntegrityStateTables) {
		var exhausted bool
		exhausted, err = c.bounds(work, soloIntegrityStateTables[c.phase])
		if err != nil {
			return false, err
		}
		if exhausted {
			c.phase++
			c.last = 0
		}
	} else {
		switch c.phase - len(soloIntegrityStateTables) {
		case 0:
			var ids []int64
			ids, err = c.ids(work, "intake_events", "rowid")
			if err != nil {
				return false, err
			}
			if len(ids) > 1 {
				ids = ids[:1]
			}
			for _, id := range ids {
				var complete bool
				if complete, err = c.eventStep(c.readContext(work), id); err != nil {
					return false, err
				}
				if !complete {
					return false, c.intake.fence(work)
				}
				c.last = id
			}
			if len(ids) == 0 {
				c.phase++
				c.last = 0
			}
		case 1:
			var ids []int64
			// Each call authenticates at most one checkpoint view.
			rows, e := g.lease.tx.QueryContext(work, `SELECT horizon_sequence FROM state_retention_checkpoints WHERE horizon_sequence>? ORDER BY horizon_sequence LIMIT 1`, c.last)
			if e != nil {
				return false, e
			}
			for rows.Next() {
				var id int64
				if e = rows.Scan(&id); e != nil {
					break
				}
				ids = append(ids, id)
			}
			if e == nil {
				e = rows.Err()
			}
			rows.Close()
			if e != nil {
				return false, e
			}
			if len(ids) == 0 {
				c.phase++
				c.last = 0
			} else {
				var complete bool
				complete, err = c.checkpointStep(c.readContext(work), ids[0])
				if err != nil {
					return false, err
				}
				if complete {
					c.last = ids[0]
					c.checkpoints++
				}
			}
		case 2:
			var complete bool
			complete, err = c.projectionStep(c.readContext(work))
			if err != nil {
				return false, err
			}
			if complete {
				c.phase++
			}
		case 3:
			ids, e := c.ids(work, "intake_outbox", "rowid")
			if e != nil {
				return false, e
			}
			for _, id := range ids {
				if e = c.intake.outbox(work, id); e != nil {
					return false, e
				}
				c.last = id
			}
			if len(ids) < 64 {
				c.phase++
				c.last = 0
			}
		}
	}
	if err = c.intake.fence(work); err != nil {
		return false, err
	}
	return c.phase == len(soloIntegrityStateTables)+4, nil
}
func (c *soloIntegrityStateCursor) ids(ctx context.Context, table, column string) ([]int64, error) {
	rows, err := c.intake.guard.lease.tx.QueryContext(ctx, `SELECT `+column+` FROM `+table+` WHERE `+column+`>? ORDER BY `+column+` LIMIT 64`, c.last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}
func (c *soloIntegrityStateCursor) bounds(ctx context.Context, table string) (bool, error) {
	g := c.intake.guard
	// Names come exclusively from the frozen list, under exact schema admission.
	rows, err := g.lease.tx.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return false, err
	}
	var predicates []string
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
			predicates = append(predicates, `(`+q+` IS NULL OR length(CAST(`+q+` AS BLOB))<=65536)`)
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return false, err
	}
	if columns == 0 {
		return false, stateRetentionUnavailable()
	}
	predicate := "1"
	if len(predicates) > 0 {
		predicate = strings.Join(predicates, " AND ")
	}
	ids, err := c.ids(ctx, table, "rowid")
	if err != nil {
		return false, err
	}
	if c.last == 0 {
		var bad bool
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid<=0)`).Scan(&bad); err != nil {
			return false, err
		}
		if bad {
			return false, stateRetentionUnavailable()
		}
	}
	for _, id := range ids {
		var bounded bool
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT `+predicate+` FROM `+table+` WHERE rowid=?`, id).Scan(&bounded); err != nil {
			return false, err
		}
		if !bounded {
			return false, stateRetentionUnavailable()
		}
		c.last = id
	}
	return len(ids) < 64, nil
}
func (c *soloIntegrityStateCursor) event(ctx context.Context, seq int64) error {
	done, err := c.eventStep(ctx, seq)
	if err != nil {
		return err
	}
	if !done {
		return domain.Fail("backpressure", "state compensation source proof is incomplete")
	}
	return nil
}

func (c *soloIntegrityStateCursor) eventStep(ctx context.Context, seq int64) (bool, error) {
	if seq != c.replayedThrough+1 {
		return false, stateRetentionUnavailable()
	}
	var compensation bool
	if err := c.intake.guard.lease.tx.QueryRowContext(ctx, `SELECT event_type='state.compensation/1' FROM intake_events WHERE rowid=?`, seq).Scan(&compensation); err != nil {
		return false, err
	}
	if !compensation {
		return true, c.originalEvent(ctx, seq)
	}
	if c.compensation == nil {
		var err error
		c.compensation, err = beginSoloIntegrityStateCompensation(ctx, c.intake.guard, seq)
		if err != nil {
			return false, err
		}
	}
	if c.compensation.sequence != seq {
		return false, stateRetentionUnavailable()
	}
	done, err := c.compensation.Step(ctx)
	if err != nil || !done {
		return false, err
	}
	v, digest, err := c.compensation.Finalize(ctx)
	if err != nil {
		return false, err
	}
	if err = c.remember(v, seq); err != nil {
		return false, err
	}
	if err = c.intake.guard.encode([]any{"compensation", seq, digest, v}); err != nil {
		return false, err
	}
	c.events++
	c.replayedThrough = seq
	c.compensation = nil
	return true, nil
}

func (c *soloIntegrityStateCursor) originalEvent(ctx context.Context, seq int64) error {
	g := c.intake.guard
	if seq != c.replayedThrough+1 {
		return stateRetentionUnavailable()
	}
	var compensation, bounded bool
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT event_type='state.compensation/1',length(CAST(event_type AS BLOB)) BETWEEN 1 AND 64 FROM intake_events WHERE rowid=?`, seq).Scan(&compensation, &bounded); err != nil {
		return err
	}
	if !bounded {
		return stateRetentionUnavailable()
	}
	var kind string
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT event_type FROM intake_events WHERE rowid=?`, seq).Scan(&kind); err != nil {
		return err
	}
	if !compensation {
		if kind == "state.change/1" {
			if err := c.historyAdmission(ctx, seq); err != nil {
				return err
			}
			if err := c.canonicalMetadata(ctx, seq); err != nil {
				return err
			}
		}
		if err := c.intake.event(ctx, seq); err != nil {
			return err
		}
		if kind == "state.change/1" {
			if err := c.replayOriginal(ctx, seq); err != nil {
				return err
			}
			c.events++
		}
		c.replayedThrough = seq
		return nil
	}
	// No compensation bytes are read without its complete retained source proof.
	return stateRetentionUnavailable()
}
func (c *soloIntegrityStateCursor) Finalize(ctx context.Context) (result soloIntegrityContentState, err error) {
	if c == nil || c.intake == nil {
		return result, stateRetentionUnavailable()
	}
	g := c.intake.guard
	defer func() {
		if err != nil {
			result = soloIntegrityContentState{}
			err = g.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	work := ctx
	if err = c.intake.fence(work); err != nil {
		return result, err
	}
	if c.phase != len(soloIntegrityStateTables)+4 {
		return result, domain.Fail("backpressure", "state source proof is incomplete")
	}
	return soloIntegrityContentState{Core: g.core, Schema: g.schema.Digest, AtomSources: c.intake.sources.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Events: c.events, Checkpoints: c.checkpoints, Views: c.views}, nil
}
