package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// historicalKeys merges two pinned, ordered identity streams. It keeps no copy
// of the cut and excludes a latest tombstone without resurrecting its seed.
// The scalar visitor runs before any semantic hydration or admission.
func (r *erasureBasisChainReader) historicalKeys(ctx context.Context, family string, consume func(string, int64, int64) error) error {
	if ctx == nil || r == nil || r.closed || r.seed == nil || r.seed.closed || consume == nil {
		return errErasureBasisChain
	}
	cursor := ""
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var seedKey, chainKey string
		seedErr := r.seed.tx.QueryRowContext(ctx, `SELECT native_key FROM cut_facts WHERE family=? AND native_key>? ORDER BY native_key LIMIT 1`, family, cursor).Scan(&seedKey)
		chainErr := r.tx.QueryRowContext(ctx, `SELECT native_key FROM erasure_basis_facts WHERE family=? AND native_key>? AND sequence<=? ORDER BY native_key LIMIT 1`, family, cursor, r.cut.Header.Sequence).Scan(&chainKey)
		if seedErr != nil && seedErr != sql.ErrNoRows {
			return seedErr
		}
		if chainErr != nil && chainErr != sql.ErrNoRows {
			return chainErr
		}
		if seedErr == sql.ErrNoRows && chainErr == sql.ErrNoRows {
			return nil
		}
		key := chainKey
		if chainErr == sql.ErrNoRows || (seedErr == nil && seedKey < chainKey) {
			key = seedKey
		}
		seq, ord, _, err := r.latestPosition(ctx, family, key)
		if err != nil {
			return err
		}
		var size, relations int64
		disposition := "live"
		if seq == 1 {
			err = r.seed.tx.QueryRowContext(ctx, `SELECT byte_count,relation_count FROM cut_facts WHERE ordinal=?`, ord).Scan(&size, &relations)
		} else if seq > 1 {
			err = r.tx.QueryRowContext(ctx, `SELECT byte_count,disposition,(SELECT count(*) FROM erasure_basis_relations x WHERE x.sequence=f.sequence AND x.ordinal=f.ordinal) FROM erasure_basis_facts f WHERE sequence=? AND ordinal=?`, seq, ord).Scan(&size, &disposition, &relations)
		} else {
			return errErasureBasisChain
		}
		if err != nil {
			return err
		}
		if disposition != "live" && disposition != "tombstone" {
			return errErasureBasisChain
		}
		if disposition == "live" {
			if size < 1 || relations < 0 {
				return errErasureBasisChain
			}
			if err = consume(key, size, relations); err != nil {
				return err
			}
		}
		cursor = key
	}
}

// historicalSnapshot uses the same semantic decoder as the verified bootstrap.
// It establishes a Snapshot at an explicit retained cut, never enrollment,
// native/catalog equality or committed-publication authority.
func (r *erasureBasisChainReader) historicalSnapshot(ctx context.Context, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error) (scopepolicy.Snapshot, int64, error) {
	var zero scopepolicy.Snapshot
	if ctx == nil || r == nil || r.closed || r.tx == nil || admit == nil || maxFacts < 1 || maxFacts > int64(math.MaxInt) || maxBytes < 1 || maxRelations < 0 {
		return zero, 0, errErasureBasisChain
	}
	var facts, totalBytes, relations int64
	for _, family := range []string{"core_metadata", "policy_state", "authorization_config", "scope_registry", "atoms", "object_guards", "atom_memberships"} {
		err := r.historicalKeys(ctx, family, func(_ string, size, count int64) error {
			if facts >= maxFacts || size > maxBytes-totalBytes || count > maxRelations-relations {
				return errErasureBasisChain
			}
			facts++
			totalBytes += size
			relations += count
			return nil
		})
		if err != nil {
			return zero, 0, err
		}
	}
	walk := func(family string, consume func(erasureBasisSourceFact, []any) error) error {
		return r.historicalKeys(ctx, family, func(key string, _, _ int64) error {
			pos, fact, err := r.ReadFact(ctx, family, key)
			if err != nil {
				return err
			}
			if pos.Disposition != "live" {
				return errErasureBasisChain
			}
			parts, err := decodeErasureBasisNativeKey(ctx, family, key)
			if err != nil {
				return err
			}
			return consume(fact, parts)
		})
	}
	return erasureBasisHistoricalSnapshot(ctx, r.cut.Header, facts, totalBytes, relations, maxFacts, maxBytes, maxRelations, admit, walk)
}
