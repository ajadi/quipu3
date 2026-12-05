package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// This is exhaustive logical intake/State coverage, not physical-byte authority.
// The component cursors' standalone scans intentionally reject other families;
// this dispatcher uses their actual proofs without fabricating their completion.
type soloIntegrityContentCompose struct {
	Core, Schema, AtomSources, Digest                                                   string
	Epoch, Events, Outboxes, Pending, Retained, StateEvents, Checkpoints, Views, Erased int64
	// ErasedStates counts supported erased first State transitions; Erased
	// includes them, so source/evidence/assertion ledger cross-counts stay exact.
	// Added in solo-content-compose/v3.
	ErasedStates int64
}

type soloIntegrityComposeCursor struct {
	parent        *soloIntegrityAtomSourceCursor
	intake        *soloIntegrityIntakeCursor
	retained      *soloIntegrityRetainedCursor
	state         *soloIntegrityStateCursor
	phase         int
	last, events  int64
	coverage      [4]int64
	first, failed bool
}

var soloIntegrityComposeCoverageTables = [...]string{
	"intake_events", "intake_outbox", "state_retention_checkpoints", "state_projection",
}

func (s *Store) beginSoloIntegrityContentCompose(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegrityComposeCursor, error) {
	i, err := s.beginSoloIntegrityContentIntake(ctx, atoms)
	if err != nil {
		return nil, err
	}
	r, err := s.beginSoloIntegrityContentRetained(ctx, atoms)
	if err != nil {
		return nil, i.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	v, err := s.beginSoloIntegrityContentState(ctx, atoms)
	if err != nil {
		return nil, i.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	c := &soloIntegrityComposeCursor{parent: atoms, intake: i, retained: r, state: v, first: true}
	if err = c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (c *soloIntegrityComposeCursor) reject(err error) error {
	if soloIntegrityLapsed(err) {
		return err
	}
	if c != nil {
		c.failed = true
		if c.parent != nil && c.parent.lease != nil && c.parent.lease.operation != nil {
			c.parent.lease.operation.noteFailed(&c.failed)
		}
		if c.parent != nil {
			_ = c.parent.reject(err)
		}
	}
	return err
}

func (c *soloIntegrityComposeCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityComposeCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.failed || c.parent == nil || c.intake == nil || c.retained == nil || c.retained.base == nil || c.state == nil || c.state.intake == nil {
		return domain.Fail("not_available", "composed content proof is unavailable")
	}
	for _, b := range []*soloIntegrityIntakeCursor{c.intake, c.retained.base, c.state.intake} {
		if b.parent != c.parent || !soloIntegrityCatalogSameSource(c.parent, b.guard) {
			return domain.Fail("conflict", "composed content source binding differs")
		}
		if err := b.fenceWith(ctx, w); err != nil {
			return err
		}
	}
	return nil
}

func (c *soloIntegrityComposeCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil {
		return false, domain.Fail("not_available", "composed content cursor is missing")
	}
	defer func() {
		if err != nil {
			done = false
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	if err = c.fence(ctx); err != nil {
		return false, err
	}
	work := ctx
	// Bound all shared replay dependencies before any component reads bodies.
	if c.phase < len(soloIntegrityStateTables) {
		c.state.last = c.last
		var exhausted bool
		exhausted, err = c.state.bounds(work, soloIntegrityStateTables[c.phase])
		if err != nil {
			return false, err
		}
		c.last = c.state.last
		if exhausted {
			c.phase++
			c.last = 0
			c.first = true
		}
	} else {
		switch c.phase - len(soloIntegrityStateTables) {
		case 0:
			// Each pending retained history version consumes one of the same 64
			// work slots as an event. No long history is hidden inside one slot.
			for n := 0; n < 1; n++ {
				if c.retained.note != nil {
					if err = c.retained.history(work); err != nil {
						return false, err
					}
					if c.retained.note == nil {
						c.events++
					}
					if err = c.fence(work); err != nil {
						return false, err
					}
					continue
				}
				var row int64
				err = c.parent.lease.tx.QueryRowContext(work, `SELECT rowid FROM intake_events WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
				if err == sql.ErrNoRows {
					err = nil
					c.phase++
					c.last = 0
					c.first = true
					break
				}
				if err != nil {
					return false, err
				}
				if row != c.state.replayedThrough+1 {
					return false, stateRetentionUnavailable()
				}
				// Only scalar classification is returned, including for malformed
				// unbounded types. Authority still precedes all body hydration.
				var original, note, state, erasedState bool
				if err = c.parent.lease.tx.QueryRowContext(work, `SELECT payload_state='original',payload_state='receipt' AND event_type IN ('client.note/1','client.note/2','conversation.turn/1','git.commit/1','worker.result/1','filesystem.change/1','scheduler.tick/1'),event_type IN ('state.change/1','state.compensation/1'),payload_state='receipt' AND event_type='state.change/1' FROM intake_events WHERE rowid=?`, row).Scan(&original, &note, &state, &erasedState); err != nil {
					return false, err
				}
				switch {
				case original && state:
					var complete bool
					complete, err = c.state.eventStep(c.state.readContext(work), row)
					if err == nil && !complete {
						return false, c.fence(work)
					}
				case original:
					err = c.intake.event(work, row)
				case note:
					err = c.retained.event(work, row)
				case erasedState:
					err = c.state.erasedEvent(c.state.readContext(work), row)
				default:
					err = domain.Fail("not_available", "unproved retained or erased intake family")
				}
				if err != nil {
					return false, err
				}
				if c.retained.note == nil {
					c.events++
				}
				c.state.replayedThrough = row
				c.last = row
				c.first = false
				if err = c.fence(work); err != nil {
					return false, err
				}
			}
		case 1:
			var horizon int64
			err = c.parent.lease.tx.QueryRowContext(work, `SELECT horizon_sequence FROM state_retention_checkpoints WHERE horizon_sequence>? ORDER BY horizon_sequence LIMIT 1`, c.last).Scan(&horizon)
			if err == sql.ErrNoRows {
				err = nil
				c.phase++
				c.last = 0
				c.first = true
			} else if err != nil {
				return false, err
			} else {
				var complete bool
				complete, err = c.state.checkpointStep(c.state.readContext(work), horizon)
				if err != nil {
					return false, err
				}
				if complete {
					c.state.checkpoints++
					c.last = horizon
				}
			}
		case 2:
			complete, e := c.state.composedProjectionStep(c.state.readContext(work))
			err = e
			if err != nil {
				return false, err
			}
			if complete {
				c.phase++
				c.last = 0
				c.first = true
			}
		case 3:
			for n := 0; n < 64; n++ {
				var row int64
				err = c.parent.lease.tx.QueryRowContext(work, `SELECT rowid FROM intake_outbox WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
				if err == sql.ErrNoRows {
					err = nil
					c.phase++
					c.last = 0
					c.first = true
					break
				}
				if err != nil {
					return false, err
				}
				if row <= 0 {
					return false, stateRetentionUnavailable()
				}
				if err = c.intake.outbox(work, row); err != nil {
					return false, err
				}
				c.last = row
				c.first = false
			}
		case 4, 5, 6, 7:
			if err = c.coverageStep(work); err != nil {
				return false, err
			}
		}
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.phase == len(soloIntegrityStateTables)+4+len(soloIntegrityComposeCoverageTables), nil
}

// coverageStep proves the exhaustive cardinality independently of component
// replay. Each unit seeks past its saved rowid and reads at most 64 identities;
// no body, aggregate or growing collection is needed. unitCheckpoint saves the
// fixed counters and continuation together with the component proof state.
func (c *soloIntegrityComposeCursor) coverageStep(ctx context.Context) error {
	which := c.phase - len(soloIntegrityStateTables) - 4
	query := `SELECT rowid FROM ` + soloIntegrityComposeCoverageTables[which]
	var args []any
	if !c.first {
		query += ` WHERE rowid>?`
		args = []any{c.last}
	}
	query += ` ORDER BY rowid LIMIT 64`
	rows, err := c.parent.lease.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var row int64
		if err = rows.Scan(&row); err != nil {
			return err
		}
		c.last, c.first = row, false
		c.coverage[which]++
		n++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if n < 64 {
		if c.coverage[which] != c.coverageExpected()[which] {
			return domain.Fail("conflict", "composed content inventory count differs")
		}
		c.phase++
		c.last, c.first = 0, true
	}
	return nil
}

func (c *soloIntegrityComposeCursor) coverageExpected() [4]int64 {
	return [4]int64{c.events, c.intake.outboxes, c.state.checkpoints, c.state.views}
}

func (c *soloIntegrityComposeCursor) Finalize(ctx context.Context) (result soloIntegrityContentCompose, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityComposeCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (result soloIntegrityContentCompose, err error) {
	if c == nil {
		return result, domain.Fail("not_available", "composed content cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentCompose{}
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	if err = c.fenceWith(ctx, w); err != nil {
		return result, err
	}
	work := ctx
	if c.phase != len(soloIntegrityStateTables)+4+len(soloIntegrityComposeCoverageTables) || c.retained.note != nil {
		return result, domain.Fail("backpressure", "composed content inventory is incomplete")
	}
	if c.coverage != c.coverageExpected() {
		return result, domain.Fail("conflict", "composed content inventory count differs")
	}
	events, outboxes, checkpoints, views := c.coverage[0], c.coverage[1], c.coverage[2], c.coverage[3]
	result = soloIntegrityContentCompose{Core: c.parent.core, Schema: c.parent.schema.Digest, AtomSources: c.intake.sources.Digest, Epoch: c.parent.owner.epoch, Events: events, Outboxes: outboxes, Pending: c.intake.pending, Retained: c.retained.base.events, StateEvents: c.state.events, Checkpoints: checkpoints, Views: views, Erased: c.retained.erased + c.state.erased, ErasedStates: c.state.erased}
	h := sha256.New()
	// Restore the historical identity bytes, with its deliberately zero expiry.
	// Child digests remain the current inputs; this adds no cross-run equality.
	identity := struct {
		soloIntegrityContentCompose
		ExpiresAt time.Time
	}{result, time.Time{}}
	err = json.NewEncoder(h).Encode([]any{"solo-content-compose/v3", identity, hex.EncodeToString(c.intake.guard.digest.Sum(nil)), hex.EncodeToString(c.retained.base.guard.digest.Sum(nil)), hex.EncodeToString(c.state.intake.guard.digest.Sum(nil))})
	if err != nil {
		return result, err
	}
	result.Digest = hex.EncodeToString(h.Sum(nil))
	if err = c.fenceWith(work, w); err != nil {
		return result, err
	}
	return result, nil
}
