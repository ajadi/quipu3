package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
)

// This seed authenticates an ordinary retained prefix against its still-present
// immutable originals. Pruned originals and retained compensation are unavailable.
// It deliberately does not trust or read the repairable state projection.
type soloIntegrityStateRetainedCursor struct {
	state   *soloIntegrityStateCursor
	horizon int64
	phase   int
	last    int64
	digest  string
	failure error
}

func beginSoloIntegrityStateRetained(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, horizon int64) (*soloIntegrityStateRetainedCursor, error) {
	if atoms == nil || atoms.store == nil || horizon < 1 {
		return nil, stateRetentionUnavailable()
	}
	state, err := atoms.store.beginSoloIntegrityContentState(ctx, atoms)
	if err != nil {
		return nil, err
	}
	_, actual, err := stateCheckpoint(ctx, atoms.lease.tx)
	if err != nil || actual != horizon {
		return nil, stateRetentionUnavailable()
	}
	return &soloIntegrityStateRetainedCursor{state: state, horizon: horizon}, nil
}

func (c *soloIntegrityStateRetainedCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.state == nil || c.state.intake == nil {
		return false, stateRetentionUnavailable()
	}
	if c.failure != nil {
		return false, c.failure
	}
	g := c.state.intake.guard
	defer func() {
		if err != nil {
			c.failure = g.reject(err)
			err, done = c.failure, false
		}
	}()
	work, cancel := soloRepairContext(ctx, g.lease.expires)
	defer cancel()
	if err = c.state.intake.fence(work); err != nil {
		return false, err
	}
	if c.phase < len(soloIntegrityCompensationTables) {
		bounds := soloIntegrityStateCompensationCursor{intake: c.state.intake}
		if err = bounds.bound(work, soloIntegrityCompensationTables[c.phase]); err != nil {
			return false, err
		}
		c.phase++
	} else if c.phase == len(soloIntegrityCompensationTables) {
		var seq int64
		err = g.lease.tx.QueryRowContext(work, `SELECT rowid FROM intake_events WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT 1`, c.last, c.horizon).Scan(&seq)
		if err == sql.ErrNoRows {
			err = nil
			if c.last != c.horizon {
				return false, stateRetentionUnavailable()
			}
			c.phase++
		} else if err != nil {
			return false, err
		} else {
			if seq != c.last+1 {
				return false, stateRetentionUnavailable()
			}
			if err = c.state.originalEvent(c.state.readContext(work), seq); err != nil {
				return false, err
			}
			c.last = seq
		}
	} else if c.phase == len(soloIntegrityCompensationTables)+1 {
		complete, proofErr := c.state.checkpointStep(c.state.readContext(work), c.horizon)
		if proofErr != nil {
			return false, proofErr
		}
		if complete {
			c.phase++
		}
	} else if c.digest == "" {
		raw, marshalErr := json.Marshal([]any{"solo-state-retained-seed/v1", c.horizon, c.state.intake.sources, hex.EncodeToString(g.digest.Sum(nil)), stateRetentionOrdered(c.state.at(c.horizon))})
		if marshalErr != nil {
			return false, marshalErr
		}
		sum := sha256.Sum256(raw)
		c.digest = hex.EncodeToString(sum[:])
	}
	if err = c.state.intake.fence(work); err != nil {
		return false, err
	}
	return c.digest != "", nil
}

func (c *soloIntegrityStateRetainedCursor) Finalize(ctx context.Context) (map[stateKey]StateView, string, error) {
	if c == nil || c.state == nil || c.digest == "" || c.failure != nil {
		return nil, "", domain.Fail("not_available", "retained State seed proof is incomplete")
	}
	g := c.state.intake.guard
	work, cancel := soloRepairContext(ctx, g.lease.expires)
	defer cancel()
	if err := c.state.intake.fence(work); err != nil {
		c.failure = g.reject(err)
		return nil, "", c.failure
	}
	return c.state.at(c.horizon), c.digest, nil
}
