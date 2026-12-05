package store

import (
	"context"
	"errors"

	"github.com/ajadi/quipu3/internal/scopepolicy"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// soloIntegrityCanonicalFTS gives a logically intact full-text index the
// layout of one complete build. That is the only layout the copy-authority
// proof (solo_integrity_content_fts.go) can compare byte for byte, and
// ordinary writers leave one segment per transaction instead.
//
// It runs before the integrity operation opens, as one ordinary Store write
// under the exclusive authority gate, so the operation's baselines already
// see its result. It reads no index or memory bytes: the decision uses segment
// counts only, and the rebuild is SQLite's own derived-index command, which
// reads the content tables inside SQLite and returns nothing. The pages it
// frees are zeroed by the sanitation that follows.
//
// It reports whether it rewrote the index. Nothing is written when each index
// is empty or one segment numbered 1, when the store is one the start refuses
// anyway, when the content exceeds the proof's budget, or when an index is not
// consistent with its content. The proof decides in all those cases: a
// damaged index is never silently rebuilt, and the start is then refused with
// the proof's own "layout is unsupported". A single segment that is not the
// canonical build (one transaction that also replaced a memory) is refused
// the same way until the next ordinary write adds a segment.
func (s *Store) soloIntegrityCanonicalFTS(ctx context.Context, owner soloIntakeAdmission, current func(context.Context) (soloIntakeAdmission, error), admit scopepolicy.Admission) (rebuilt bool, err error) {
	if err = s.authority.LockContext(ctx); err != nil {
		return false, err
	}
	defer s.authority.Unlock()
	g, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, g.close()) }()
	if err = owner.prepare(ctx, s, g.tx); err != nil {
		return false, err
	}
	work, err := g.arm(owner.expiresAt)
	if err != nil {
		return false, err
	}
	if _, err = current(work); err != nil {
		return false, err
	}
	// The gate again, now under the exclusive authority: a store that became
	// unsupported or busy since the caller's check is not rewritten. The
	// caller's next check returns the refusal.
	if soloIntegrityUnsupportedStore(work, g.tx, owner.principal) != nil {
		return false, soloIntegrityContextError(work)
	}
	// The proof's own scalar admission: outside it, the proof answers.
	var atoms, total, largest int64
	if err = g.tx.QueryRowContext(work, `SELECT count(*),coalesce(sum(length(CAST(content_folded AS BLOB))),0),coalesce(max(length(CAST(content_folded AS BLOB))),0) FROM atoms`).Scan(&atoms, &total, &largest); err != nil {
		return false, err
	}
	if atoms > soloFTSMaxAtoms || total > soloFTSMaxBytes || largest > soloFTSMaxHead {
		return false, nil
	}
	incremental := false
	for _, name := range soloFTSIndexes {
		var segments, highest int64
		if err = g.tx.QueryRowContext(work, "SELECT count(DISTINCT segid),coalesce(max(segid),0) FROM "+name+"_idx").Scan(&segments, &highest); err != nil {
			return false, err
		}
		incremental = incremental || segments > 1 || highest > 1
	}
	if !incremental {
		return false, nil
	}
	for _, name := range soloFTSIndexes {
		if _, err = g.tx.ExecContext(work, "INSERT INTO "+name+"("+name+",rank) VALUES('integrity-check',1)"); err != nil {
			var failure sqlite3.Error
			if errors.As(err, &failure) && failure.Code == sqlite3.ErrCorrupt {
				return false, nil
			}
			return false, err
		}
	}
	if err = admitAuthorization(work, admit, map[string]any{"operation": "integrity.start", "component": "fts", "action": "canonical_layout", "core_id": s.identity, "heads": atoms}); err != nil {
		return false, err
	}
	for _, name := range soloFTSIndexes {
		if _, err = g.tx.ExecContext(work, "INSERT INTO "+name+"("+name+") VALUES('rebuild')"); err != nil {
			return false, err
		}
	}
	if _, err = current(work); err != nil {
		return false, err
	}
	if err = g.commit(); err != nil {
		return false, err
	}
	return true, nil
}
