package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// historicalEvidenceSnapshot resolves closure subjects at this exact retained
// chain cut. A latest tombstone cannot fall back to its bootstrap predecessor.
// It proves retained semantics, not issuer provenance or complete enrollment.
func (r *erasureBasisChainReader) historicalEvidenceSnapshot(ctx context.Context, base scopepolicy.Snapshot, authorities []erasureAuthority, maxFacts, maxBytes, maxRelations int64, admit func(context.Context, json.RawMessage) error) (scopepolicy.Snapshot, error) {
	if ctx == nil || r == nil || r.closed || r.tx == nil || r.seed == nil || r.seed.closed || r.seed.tx == nil {
		return scopepolicy.Snapshot{}, errErasureBasisChain
	}
	cost := func(family, key string) (int64, int64, error) {
		seq, ordinal, _, err := r.latestPosition(ctx, family, key)
		if err != nil {
			return 0, 0, err
		}
		if seq == 0 {
			return 0, 0, sql.ErrNoRows
		}
		var size, relations int64
		disposition := "live"
		if seq == 1 {
			err = r.seed.tx.QueryRowContext(ctx, `SELECT byte_count,relation_count FROM cut_facts WHERE ordinal=? AND family=? AND native_key=?`, ordinal, family, key).Scan(&size, &relations)
		} else {
			err = r.tx.QueryRowContext(ctx, `SELECT byte_count,disposition,(SELECT count(*) FROM erasure_basis_relations x WHERE x.sequence=f.sequence AND x.ordinal=f.ordinal) FROM erasure_basis_facts f WHERE sequence=? AND ordinal=? AND family=? AND native_key=?`, seq, ordinal, family, key).Scan(&size, &disposition, &relations)
		}
		if err != nil {
			return 0, 0, err
		}
		if disposition != "live" {
			return 0, 0, errErasureBasisChain
		}
		return size, relations, nil
	}
	hydrate := func(family, key string) (erasureBasisSourceFact, error) {
		position, fact, err := r.ReadFact(ctx, family, key)
		if err != nil {
			return erasureBasisSourceFact{}, err
		}
		if position.Disposition != "live" {
			return erasureBasisSourceFact{}, errErasureBasisChain
		}
		return fact, nil
	}
	return erasureHistoricalEvidenceSnapshot(ctx, r.cut.Header, base, authorities, maxFacts, maxBytes, maxRelations, admit, cost, hydrate)
}
