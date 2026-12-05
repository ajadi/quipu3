package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"

	"github.com/ajadi/quipu3/internal/domain"
)

// Checkpoint bodies are compared against incrementally authenticated canonical
// history. A marker or a self-consistent body hash cannot supply missing history.
type soloIntegrityStateCheckpoint struct {
	horizon          int64
	expected         []StateView
	index            int
	bytes, wantBytes int
	wantHash         string
	bindings         []stateRetentionBinding
}

func (c *soloIntegrityStateCursor) canonicalMetadata(ctx context.Context, seq int64) error {
	var valid bool
	err := c.intake.guard.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e
 JOIN state_effects x ON x.sequence=e.rowid AND x.receipt_id=e.receipt_id
 JOIN state_intake_identities i ON i.receipt_id=e.receipt_id
 JOIN state_authority a ON a.receipt_id=e.receipt_id
 WHERE e.rowid=? AND x.fingerprint=e.fingerprint AND i.fingerprint=e.fingerprint
 AND x.project_scope=i.project_scope AND x.kind=i.kind AND x.entity_id=i.entity_id
 AND i.sequence=e.rowid AND x.revision=i.revision AND a.fingerprint=e.fingerprint AND a.project_scope=x.project_scope
 AND a.policy_epoch>0 AND length(CAST(a.principal AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(x.project_scope AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(x.kind AS BLOB)) BETWEEN 1 AND 64
 AND length(CAST(x.entity_id AS BLOB)) BETWEEN 1 AND 128
 AND x.revision>0 AND x.outcome IN ('accepted','unauthorized','stale','conflict','out_of_order'))`, seq).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return stateRetentionUnavailable()
	}
	return nil
}

// These are aggregate cursor retention budgets, independent of the per-Step
// limit. Charging fixed metadata overhead bounds maps, slices and view strings.
const soloIntegrityStateHistoryMax = 256
const soloIntegrityStateHistoryBytes = 1 << 20
const soloIntegrityStateHistoryOverhead = 1024

func (c *soloIntegrityStateCursor) historyAdmission(ctx context.Context, seq int64) error {
	var accepted bool
	if err := c.intake.guard.lease.tx.QueryRowContext(ctx, `SELECT outcome='accepted' FROM state_effects WHERE sequence=?`, seq).Scan(&accepted); err != nil {
		return err
	}
	// Reserve the entire maximum envelope plus view metadata before any body is
	// hydrated. The unused reservation is released by charging the actual view.
	if accepted && (c.historyCount >= soloIntegrityStateHistoryMax || c.historyBytes > soloIntegrityStateHistoryBytes-65536-soloIntegrityStateHistoryOverhead) {
		return c.intake.guard.reject(soloIntegrityWorkError(ctx, stateRetentionUnavailable()))
	}
	return nil
}

func (c *soloIntegrityStateCursor) remember(v StateView, seq int64) error {
	k := stateKey{v.ProjectScope, v.Kind, v.EntityID}
	bytes := soloIntegrityStateHistoryOverhead + len(v.ProjectScope) + len(v.Kind) + len(v.EntityID) + len(v.Status) + len(v.Detail)
	if c.historyCount >= soloIntegrityStateHistoryMax || bytes > soloIntegrityStateHistoryBytes-c.historyBytes {
		return c.intake.guard.reject(stateRetentionUnavailable())
	}
	if _, ok := c.canonical[k]; !ok && len(c.canonical) >= stateRetentionEntities {
		return c.intake.guard.reject(stateRetentionUnavailable())
	}
	c.historyCount++
	c.historyBytes += bytes
	c.canonical[k] = v
	c.history[k] = append(c.history[k], v)
	return nil
}
func (c *soloIntegrityStateCursor) replayOriginal(ctx context.Context, seq int64) error {
	var project, kind, id, outcome string
	if err := c.intake.guard.lease.tx.QueryRowContext(ctx, `SELECT project_scope,kind,entity_id,outcome FROM state_effects WHERE sequence=?`, seq).Scan(&project, &kind, &id, &outcome); err != nil {
		return err
	}
	k := stateKey{project, kind, id}
	next := make(map[stateKey]StateView, len(c.canonical))
	for key, v := range c.canonical {
		next[key] = v
	}
	views, err := stateRetentionReplay(ctx, c.intake.guard.lease.tx, seq, seq-1, next)
	if err != nil {
		return err
	}
	if outcome == "accepted" {
		v := views[k]
		if err := c.remember(v, seq); err != nil {
			return err
		}
	}
	if len(c.canonical) > stateRetentionEntities {
		return stateRetentionUnavailable()
	}
	return nil
}

func (c *soloIntegrityStateCursor) at(horizon int64) map[stateKey]StateView {
	result := map[stateKey]StateView{}
	for k, history := range c.history {
		n := sort.Search(len(history), func(i int) bool { return history[i].SourceSequence > horizon })
		if n > 0 {
			result[k] = history[n-1]
		}
	}
	return result
}

func (c *soloIntegrityStateCursor) checkpointStep(ctx context.Context, horizon int64) (bool, error) {
	g := c.intake.guard
	if horizon <= 0 || horizon > c.replayedThrough {
		return false, stateRetentionUnavailable()
	}
	if c.checkpointProof == nil {
		var count, total int
		var valid bool
		var hash string
		err := g.lease.tx.QueryRowContext(ctx, `SELECT view_count,content_bytes,
 view_count BETWEEN 0 AND 256 AND content_bytes BETWEEN 0 AND 1048576
 AND length(CAST(bindings_hash AS BLOB))=64 AND recorded_at>0
 FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&count, &total, &valid)
		if err != nil {
			return false, err
		}
		if !valid {
			return false, stateRetentionUnavailable()
		}
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT bindings_hash FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&hash); err != nil {
			return false, err
		}
		if err = erasureIdentityAvailable(ctx, g.lease.tx, "state_checkpoint", strconv.FormatInt(horizon, 10)); err != nil {
			return false, err
		}
		expected := stateRetentionOrdered(c.at(horizon))
		if len(expected) != count {
			return false, stateRetentionUnavailable()
		}
		c.checkpointProof = &soloIntegrityStateCheckpoint{horizon: horizon, expected: expected, wantBytes: total, wantHash: hash, bindings: []stateRetentionBinding{}}
	}
	p := c.checkpointProof
	if p.horizon != horizon {
		return false, stateRetentionUnavailable()
	}
	if p.index < len(p.expected) {
		v := p.expected[p.index]
		var bounded bool
		err := g.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(project_scope AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(kind AS BLOB)) BETWEEN 1 AND 64 AND length(CAST(entity_id AS BLOB)) BETWEEN 1 AND 128
 AND length(CAST(payload_hash AS BLOB))=64 AND length(CAST(payload AS BLOB))<=65536
 FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 1 OFFSET ?`, horizon, p.index).Scan(&bounded)
		if err != nil {
			return false, err
		}
		if !bounded {
			return false, stateRetentionUnavailable()
		}
		var project, kind, id, hash string
		var revision, seq int64
		err = g.lease.tx.QueryRowContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,payload_hash FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 1 OFFSET ?`, horizon, p.index).Scan(&project, &kind, &id, &revision, &seq, &hash)
		if err != nil {
			return false, err
		}
		if project != v.ProjectScope || kind != v.Kind || id != v.EntityID || revision != v.Revision || seq != v.SourceSequence {
			return false, stateRetentionUnavailable()
		}
		if err = erasureStateAvailable(ctx, g.lease.tx, project, kind, id); err != nil {
			return false, err
		}
		if err = g.fence(ctx); err != nil {
			return false, err
		}
		var body string
		if err = g.lease.tx.QueryRowContext(ctx, `SELECT payload FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, horizon, project, kind, id).Scan(&body); err != nil {
			return false, err
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return false, err
		}
		if string(raw) != body || knowledgeHash(raw) != hash {
			return false, stateRetentionUnavailable()
		}
		p.bindings = append(p.bindings, stateRetentionBinding{project, kind, id, revision, seq, hash, len(raw)})
		p.bytes += len(raw)
		p.index++
		if err = g.encode([]any{"checkpoint-view", horizon, v, hash}); err != nil {
			return false, err
		}
		return false, nil
	}
	var rows int
	if err := g.lease.tx.QueryRowContext(ctx, `SELECT count(*) FROM state_retention_views WHERE horizon_sequence=?`, horizon).Scan(&rows); err != nil {
		return false, err
	}
	raw, err := json.Marshal(p.bindings)
	if err != nil {
		return false, err
	}
	if rows != len(p.expected) || p.bytes != p.wantBytes || knowledgeHash(raw) != p.wantHash {
		return false, stateRetentionUnavailable()
	}
	if err = g.encode([]any{"checkpoint", horizon, p.wantHash, p.bytes, rows}); err != nil {
		return false, err
	}
	c.checkpointProof = nil
	return true, nil
}

func (c *soloIntegrityStateCursor) projectionStep(ctx context.Context) (bool, error) {
	g := c.intake.guard
	cursor, horizon, err := stateCheckpoint(ctx, g.lease.tx)
	if err != nil {
		return false, err
	}
	if cursor < 0 || horizon < 0 || horizon > cursor || cursor > c.replayedThrough {
		return false, stateRetentionUnavailable()
	}
	expected := c.at(cursor)
	if c.projectionSeen == nil {
		c.projectionSeen = map[stateKey]bool{}
	}
	var row int64
	err = g.lease.tx.QueryRowContext(ctx, `SELECT rowid FROM state_projection WHERE rowid>? ORDER BY rowid LIMIT 1`, c.projectionLast).Scan(&row)
	if err == sql.ErrNoRows {
		if len(c.projectionSeen) != len(expected) {
			return false, stateRetentionUnavailable()
		}
		if horizon > 0 {
			var proof int
			if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*) FROM state_retention_checkpoints WHERE horizon_sequence=?`, horizon).Scan(&proof); err != nil || proof != 1 {
				return false, soloIntegritySafeWorkError(ctx, err, stateRetentionUnavailable())
			}
		}
		return true, g.encode([]any{"projection-end", cursor, horizon, len(expected)})
	}
	if err != nil {
		return false, err
	}
	var bounded bool
	err = g.lease.tx.QueryRowContext(ctx, `SELECT length(CAST(project_scope AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(kind AS BLOB)) BETWEEN 1 AND 64 AND length(CAST(entity_id AS BLOB)) BETWEEN 1 AND 128 AND length(CAST(status AS BLOB))<=64 AND length(CAST(detail AS BLOB))<=65536 FROM state_projection WHERE rowid=?`, row).Scan(&bounded)
	if err != nil {
		return false, err
	}
	if !bounded {
		return false, stateRetentionUnavailable()
	}
	var project, kind, id string
	var rev, seq, updated int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,updated_at FROM state_projection WHERE rowid=?`, row).Scan(&project, &kind, &id, &rev, &seq, &updated); err != nil {
		return false, err
	}
	k := stateKey{project, kind, id}
	v, ok := expected[k]
	if !ok || v.Revision != rev || v.SourceSequence != seq || v.ObservedAt.UnixMicro() != updated || c.projectionSeen[k] {
		return false, stateRetentionUnavailable()
	}
	if err = erasureStateAvailable(ctx, g.lease.tx, project, kind, id); err != nil {
		return false, err
	}
	// No projection body is fetched: exact authorized canonical bytes supply the
	// comparison operands, and SQL returns only the equality result.
	var equal bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT status=? AND detail=? FROM state_projection WHERE rowid=?`, v.Status, v.Detail, row).Scan(&equal); err != nil {
		return false, err
	}
	if !equal {
		return false, stateRetentionUnavailable()
	}
	if err = g.encode([]any{"projection", v}); err != nil {
		return false, err
	}
	c.projectionSeen[k] = true
	c.projectionLast = row
	c.views++
	return false, nil
}

func (c *soloIntegrityStateCursor) checkpoint(ctx context.Context, horizon int64) error {
	done, err := c.checkpointStep(ctx, horizon)
	if err != nil {
		return err
	}
	if !done {
		return domain.Fail("backpressure", "checkpoint proof is incomplete")
	}
	return nil
}
func (c *soloIntegrityStateCursor) projection(ctx context.Context) error {
	done, err := c.projectionStep(ctx)
	if err != nil {
		return err
	}
	if !done {
		return domain.Fail("backpressure", "projection proof is incomplete")
	}
	return nil
}
