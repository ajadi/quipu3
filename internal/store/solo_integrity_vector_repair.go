package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"

	"github.com/ajadi/quipu3/internal/domain"
)

// This bounded repair authenticates managed originals through the completed
// FTS parent. Protected vectors stay canonical and never enter a legacy index.
// A missing legacy original is unavailable, not permission to regenerate it.
type soloIntegrityVectorRepair struct {
	repair        *soloIntegrityFTSRepair
	phase         int
	first         bool
	last          int64
	values        []any
	generations   []soloVectorRepairGeneration
	ready, closed bool
}
type soloVectorRepairGeneration struct {
	id         int64
	dimensions int
}

func (s *Store) beginSoloIntegrityVectorRepair(ctx context.Context, r *soloIntegrityFTSRepair) (*soloIntegrityVectorRepair, error) {
	if s == nil || r == nil || r.atoms == nil || r.atoms.store != s {
		return nil, domain.Fail("not_available", "vector repair requires writer-bound originals")
	}
	if err := r.fence(ctx); err != nil {
		return nil, err
	}
	var oversized, invalid bool
	// The 64-row bound dominates the byte bound: 64 rows of 768 float32 are
	// about 192 KiB, so the canonical proof's 4 MiB raise does not apply here.
	err := r.atoms.lease.tx.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM embedding_generations)+(SELECT count(*) FROM atom_embeddings)+(SELECT count(*) FROM atom_vec_rows)>64 OR
 coalesce((SELECT sum(length(vector)) FROM atom_embeddings),0)>2097152 OR
 EXISTS(SELECT 1 FROM atom_embeddings WHERE length(CAST(atom_id AS BLOB))>256 OR length(vector)>32768) OR
 EXISTS(SELECT 1 FROM atom_vec_rows WHERE length(CAST(atom_id AS BLOB))>256) OR
 EXISTS(SELECT 1 FROM embedding_generations WHERE length(CAST(model_id AS BLOB))+length(CAST(model_revision AS BLOB))+length(CAST(adapter_version AS BLOB))+length(CAST(preparation AS BLOB))>4096),
 EXISTS(SELECT 1 FROM embedding_generations WHERE id<=0 OR dimensions<1 OR dimensions>8192 OR status NOT IN ('active','building','retired') OR vec_index_version NOT IN (0,1,2)) OR
 (SELECT count(*) FROM embedding_generations WHERE status='active')>1 OR
 (SELECT count(*) FROM embedding_generations WHERE status='building')>1 OR
 EXISTS(SELECT 1 FROM atom_embeddings e LEFT JOIN atoms a ON a.id=e.atom_id LEFT JOIN embedding_generations g ON g.id=e.generation_id WHERE a.id IS NULL OR g.id IS NULL OR a.authorization_model!='scope-policy-v1') OR
 EXISTS(SELECT 1 FROM atom_vec_rows m LEFT JOIN atom_embeddings e ON e.atom_id=m.atom_id AND e.generation_id=m.generation_id WHERE e.atom_id IS NULL OR m.vec_rowid<=0)`).Scan(&oversized, &invalid)
	if err != nil {
		return nil, err
	}
	if oversized {
		return nil, domain.Fail("backpressure", "vector repair exceeds 64 canonical rows/2MiB")
	}
	if invalid {
		return nil, domain.Fail("not_available", "vector repair canonical identity is unavailable")
	}
	return &soloIntegrityVectorRepair{repair: r, first: true}, nil
}

// One canonical row per call. No native index is read as canonical authority.
func (c *soloIntegrityVectorRepair) Step(ctx context.Context) (bool, error) {
	if c == nil || c.closed {
		return false, domain.Fail("not_available", "vector repair is closed")
	}
	r := c.repair
	if err := r.fence(ctx); err != nil {
		return false, err
	}
	if !r.ready {
		return false, domain.Fail("not_available", "vector repair parent staging incomplete")
	}
	if c.ready {
		return true, nil
	}
	tables := []string{"embedding_generations", "atom_embeddings", "atom_vec_rows"}
	var row int64
	err := r.atoms.lease.tx.QueryRowContext(ctx, `SELECT rowid FROM `+tables[c.phase]+` WHERE (? OR rowid>?) ORDER BY rowid LIMIT 1`, c.first, c.last).Scan(&row)
	if errors.Is(err, sql.ErrNoRows) {
		c.phase++
		c.first = true
		c.last = 0
		c.ready = c.phase == 3
		return c.ready, nil
	}
	if err != nil {
		return false, err
	}
	var value any
	if c.phase == 0 {
		var model, revision, adapter, preparation, status string
		var dimensions int
		var created int64
		err = r.atoms.lease.tx.QueryRowContext(ctx, `SELECT model_id,model_revision,dimensions,adapter_version,preparation,status,created_at FROM embedding_generations WHERE id=?`, row).Scan(&model, &revision, &dimensions, &adapter, &preparation, &status, &created)
		if err == nil && (model == "" || adapter == "" || created <= 0) {
			err = domain.Fail("not_available", "vector generation metadata differs")
		}
		if err == nil {
			c.generations = append(c.generations, soloVectorRepairGeneration{row, dimensions})
			value = []any{"generation", row, model, revision, dimensions, adapter, preparation, status, created}
		}
	} else if c.phase == 1 {
		var atom string
		var generation, created, atomRow int64
		var dimensions int
		var blob []byte
		err = r.atoms.lease.tx.QueryRowContext(ctx, `SELECT e.atom_id,e.generation_id,e.created_at,g.dimensions,a.rowid,e.vector FROM atom_embeddings e JOIN embedding_generations g ON g.id=e.generation_id JOIN atoms a ON a.id=e.atom_id WHERE e.rowid=?`, row).Scan(&atom, &generation, &created, &dimensions, &atomRow, &blob)
		if err == nil && (created <= 0 || len(blob) != 4*dimensions) {
			err = domain.Fail("not_available", "retained vector dimensions differ")
		}
		if err == nil {
			for off := 0; off < len(blob); off += 4 {
				v := math.Float32frombits(binary.LittleEndian.Uint32(blob[off : off+4]))
				if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
					err = domain.Fail("not_available", "retained vector contains nonfinite values")
					break
				}
			}
		}
		// The parent's scratch row exists only after current GET/HISTORY and
		// retention authority have been checked for this canonical head.
		var proven bool
		if err == nil {
			err = r.staged.scratch.reference.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atoms WHERE rowid=? AND authorization_model='scope-policy-v1')`, atomRow).Scan(&proven)
		}
		if err == nil && !proven {
			err = domain.Fail("not_available", "retained vector original is unproven")
		}
		if err == nil {
			value = []any{"embedding", row, atom, generation, created, blob}
		}
	} else {
		var atom string
		var generation int64
		err = r.atoms.lease.tx.QueryRowContext(ctx, `SELECT atom_id,generation_id FROM atom_vec_rows WHERE vec_rowid=?`, row).Scan(&atom, &generation)
		if err == nil {
			value = []any{"mapping", row, atom, generation}
		}
	}
	if err != nil {
		return false, err
	}
	c.values = append(c.values, value)
	c.last = row
	c.first = false
	return false, r.atoms.lease.check()
}

func (c *soloIntegrityVectorRepair) Witness(ctx context.Context) (string, error) {
	if c == nil || c.closed || !c.ready {
		return "", domain.Fail("not_available", "vector repair staging incomplete")
	}
	if err := c.repair.fence(ctx); err != nil {
		return "", err
	}
	// Native pages and vec_index_version are derived; including them would
	// invalidate an otherwise identical durable receipt after its own repair.
	raw, err := json.Marshal([]any{"solo-vector-repair-input/v1", c.values})
	if err != nil {
		return "", err
	}
	return soloDigest(raw), nil
}

func (c *soloIntegrityVectorRepair) Apply(ctx context.Context) error {
	if _, err := c.Witness(ctx); err != nil {
		return err
	}
	return c.applyStaged(ctx)
}

// applyStaged follows the caller's joint unchanged-original fence. Other
// selected derived families may already have written in this transaction.
func (c *soloIntegrityVectorRepair) applyStaged(ctx context.Context) error {
	if c == nil || c.closed || !c.ready {
		return domain.Fail("not_available", "vector repair staging incomplete")
	}
	if err := soloIntegrityJobOwner(ctx, &c.repair.admission); err != nil {
		return err
	}
	if err := c.repair.atoms.lease.check(); err != nil {
		return err
	}
	tx := c.repair.atoms.lease.tx
	for _, g := range c.generations {
		table := vecTable(g.id)
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
			return err
		}
		if err := createVectorTable(ctx, tx, g.id, g.dimensions); err != nil {
			return err
		}
		// All supported originals are managed: their exact canonical retrieval
		// intentionally leaves this legacy-only physical index empty.
		if _, err := tx.ExecContext(ctx, `UPDATE embedding_generations SET vec_index_version=? WHERE id=?`, vecIndexVersion, g.id); err != nil {
			return err
		}
	}
	return c.repair.atoms.lease.check()
}

func (c *soloIntegrityVectorRepair) Close() error {
	if c != nil {
		c.closed = true
		c.values = nil
		c.generations = nil
	}
	return nil
}
