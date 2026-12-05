package store

import (
	"bytes"
	"context"
	"database/sql"
	"math"
	"slices"
)

// This reader exposes verified retained facts at an explicit cut. It is not a
// semantic scopepolicy Snapshot and confers no writer enrollment capability.
type erasureBasisChainReader struct {
	tx                     *sql.Tx
	seed                   *erasureBasisBootstrapReader
	cut                    erasureBasisChainCommit
	maxBytes, maxRelations int64
	owned, closed          bool
}

func (s *erasureBasisChainStore) openReader(ctx context.Context, sequence int64) (*erasureBasisChainReader, error) {
	if ctx == nil || s == nil || s.db == nil {
		return nil, errErasureBasisChain
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	r, err := s.readerUsing(ctx, tx, sequence)
	if err != nil {
		tx.Rollback()
		return nil, err
	}
	r.owned = true
	return r, nil
}
func (r *erasureBasisChainReader) Close() error {
	if r == nil || r.closed {
		return errErasureBasisChain
	}
	r.closed = true
	e := r.seed.Close()
	if r.owned {
		if err := r.tx.Rollback(); e == nil {
			e = err
		}
	}
	return e
}
func (s *erasureBasisChainStore) readerUsing(ctx context.Context, tx *sql.Tx, sequence int64) (*erasureBasisChainReader, error) {
	if ctx == nil || s == nil || tx == nil || sequence < 1 {
		return nil, errErasureBasisChain
	}
	seed, err := s.seed.openReader(ctx, s.maxBytes, s.maxRelations)
	if err != nil {
		return nil, err
	}
	r := &erasureBasisChainReader{tx: tx, seed: seed, cut: s.seedCommit(), maxBytes: s.maxBytes, maxRelations: s.maxRelations}
	ok := false
	defer func() {
		if !ok {
			seed.Close()
		}
	}()
	if err = validateErasureBasisChain(ctx, tx); err != nil {
		return nil, err
	}
	if err = s.seedBinding(ctx, tx); err != nil {
		return nil, err
	}
	var n int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_commits WHERE sequence<=?`, sequence).Scan(&n); err != nil {
		return nil, err
	}
	if n != sequence-1 {
		return nil, errErasureBasisChain
	}
	// No partially published candidate may masquerade as an immutable committed
	// store, even when the caller asks for an older cut.
	for _, table := range []string{"erasure_basis_facts", "erasure_basis_chunks", "erasure_basis_relations"} {
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` x WHERE NOT EXISTS(SELECT 1 FROM erasure_basis_commits h WHERE h.sequence=x.sequence)`).Scan(&n); err != nil {
			return nil, err
		}
		if n != 0 {
			return nil, errErasureBasisChain
		}
	}
	for seq := int64(2); seq <= sequence; seq++ {
		c, e := readErasureBasisChainCommit(ctx, tx, seq)
		if e != nil {
			return nil, e
		}
		p := r.cut
		if c.Header.Sequence != seq || c.Header.PreviousHash != p.Digest || c.Header.CoreID != p.Header.CoreID || c.Header.SchemaVersion != p.Header.SchemaVersion || c.Header.RuleVersion != p.Header.RuleVersion || c.Header.SourceEpoch < p.Header.SourceEpoch {
			return nil, errErasureBasisChain
		}
		e = walkErasureBasisChainCommit(ctx, tx, c, s.maxBytes, s.maxRelations, func(pos erasureBasisFactPosition, f erasureBasisSourceFact) error {
			ps, po, pv, e := r.latestPosition(ctx, f.Family, f.NativeKey)
			if e != nil {
				return e
			}
			if pv == math.MaxInt64 || pos.PriorSequence != ps || pos.PriorOrdinal != po || pos.FactVersion != pv+1 {
				return errErasureBasisChain
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
		r.cut = c
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return r, nil
}
func (r *erasureBasisChainReader) latestPosition(ctx context.Context, family, key string) (sequence, ordinal, version int64, err error) {
	if ctx == nil || r == nil || r.closed {
		return 0, 0, 0, errErasureBasisChain
	}
	if _, err = decodeErasureBasisNativeKey(ctx, family, key); err != nil {
		return
	}
	err = r.tx.QueryRowContext(ctx, `SELECT sequence,ordinal,fact_version FROM erasure_basis_facts WHERE family=? AND native_key=? AND sequence<=? ORDER BY sequence DESC LIMIT 1`, family, key, r.cut.Header.Sequence).Scan(&sequence, &ordinal, &version)
	if err == nil {
		return
	}
	if err != sql.ErrNoRows {
		return
	}
	err = r.seed.tx.QueryRowContext(ctx, `SELECT ordinal FROM cut_facts WHERE family=? AND native_key=?`, family, key).Scan(&ordinal)
	if err == sql.ErrNoRows {
		return 0, 0, 0, nil
	}
	if err != nil {
		return
	}
	return 1, ordinal, 1, nil
}
func (r *erasureBasisChainReader) ReadFact(ctx context.Context, family, key string) (erasureBasisFactPosition, erasureBasisSourceFact, error) {
	seq, ord, _, err := r.latestPosition(ctx, family, key)
	if err != nil {
		return erasureBasisFactPosition{}, erasureBasisSourceFact{}, err
	}
	if seq == 0 {
		return erasureBasisFactPosition{}, erasureBasisSourceFact{}, sql.ErrNoRows
	}
	if seq == 1 {
		f, e := r.seed.readOrdinal(ctx, ord)
		return erasureBasisFactPosition{Ordinal: ord, FactVersion: 1, ProducerKind: "bootstrap", ProducerKey: f.NativeKey, Disposition: "live"}, f, e
	}
	// Tombstones are returned explicitly; never fall back to the bootstrap fact.
	return readErasureBasisChainFact(ctx, r.tx, seq, ord, r.maxBytes, r.maxRelations)
}

func readErasureBasisChainFact(ctx context.Context, tx *sql.Tx, seq, ord, maxBytes, maxRelations int64) (erasureBasisFactPosition, erasureBasisSourceFact, error) {
	var p erasureBasisFactPosition
	var f erasureBasisSourceFact
	fail := func(e error) (erasureBasisFactPosition, erasureBasisSourceFact, error) { return p, f, e }
	if ctx == nil || tx == nil || seq < 1 || ord < 1 || maxBytes < 1 || maxRelations < 0 {
		return fail(errErasureBasisChain)
	}
	var size, chunks, relations, fb, kb, hb, pkb, ptb, db int64
	err := tx.QueryRowContext(ctx, `SELECT byte_count,chunk_count,length(CAST(family AS BLOB)),length(CAST(native_key AS BLOB)),length(CAST(metadata_hash AS BLOB)),length(CAST(producer_key AS BLOB)),length(CAST(producer_kind AS BLOB)),length(CAST(disposition AS BLOB)) FROM erasure_basis_facts WHERE sequence=? AND ordinal=?`, seq, ord).Scan(&size, &chunks, &fb, &kb, &hb, &pkb, &ptb, &db)
	if err != nil {
		return fail(err)
	}
	if size < 1 || size > maxBytes || size > int64(math.MaxInt) || chunks != 1+(size-1)/4096 || fb < 1 || fb > 64 || kb < 1 || kb > 2048 || hb != 64 || pkb < 1 || pkb > 2048 || ptb < 1 || ptb > 16 || db < 1 || db > 16 {
		return fail(errErasureBasisChain)
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_relations WHERE sequence=? AND ordinal=?`, seq, ord).Scan(&relations); err != nil {
		return fail(err)
	}
	if relations > maxRelations || relations > int64(math.MaxInt) {
		return fail(errErasureBasisChain)
	}
	var ps, po sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT ordinal,family,native_key,fact_version,prior_sequence,prior_ordinal,producer_kind,producer_key,native_revision,disposition,metadata_hash FROM erasure_basis_facts WHERE sequence=? AND ordinal=?`, seq, ord).Scan(&p.Ordinal, &f.Family, &f.NativeKey, &p.FactVersion, &ps, &po, &p.ProducerKind, &p.ProducerKey, &f.NativeRevision, &p.Disposition, &f.MetadataHash)
	if err != nil {
		return fail(err)
	}
	if ps.Valid != po.Valid || (ps.Valid && (ps.Int64 < 1 || po.Int64 < 1)) {
		return fail(errErasureBasisChain)
	}
	p.PriorSequence = ps.Int64
	p.PriorOrdinal = po.Int64
	var n, total int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(bytes)),0) FROM erasure_basis_chunks WHERE sequence=? AND ordinal=?`, seq, ord).Scan(&n, &total); err != nil {
		return fail(err)
	}
	if n != chunks || total != size {
		return fail(errErasureBasisChain)
	}
	f.Metadata = make([]byte, 0, int(size))
	for i := int64(1); i <= chunks; i++ {
		var length int64
		if err = tx.QueryRowContext(ctx, `SELECT length(bytes) FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? AND chunk=?`, seq, ord, i).Scan(&length); err != nil {
			return fail(err)
		}
		if length != min(int64(4096), size-int64(len(f.Metadata))) {
			return fail(errErasureBasisChain)
		}
		var part []byte
		if err = tx.QueryRowContext(ctx, `SELECT bytes FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? AND chunk=?`, seq, ord, i).Scan(&part); err != nil {
			return fail(err)
		}
		f.Metadata = append(f.Metadata, part...)
	}
	for i := int64(1); i <= relations; i++ {
		var a, b, c int64
		if err = tx.QueryRowContext(ctx, `SELECT length(CAST(predicate AS BLOB)),length(CAST(target_family AS BLOB)),length(CAST(target_native_key AS BLOB)) FROM erasure_basis_relations WHERE sequence=? AND ordinal=? AND relation=?`, seq, ord, i).Scan(&a, &b, &c); err != nil {
			return fail(err)
		}
		if a < 1 || a > 64 || b < 1 || b > 64 || c < 1 || c > 2048 {
			return fail(errErasureBasisChain)
		}
		var rel erasureBasisSourceRelation
		if err = tx.QueryRowContext(ctx, `SELECT predicate,target_family,target_native_key,target_revision FROM erasure_basis_relations WHERE sequence=? AND ordinal=? AND relation=?`, seq, ord, i).Scan(&rel.Predicate, &rel.TargetFamily, &rel.TargetNativeKey, &rel.TargetRevision); err != nil {
			return fail(err)
		}
		if i > 1 && compareErasureBasisRelations(f.Relations[len(f.Relations)-1], rel) >= 0 {
			return fail(errErasureBasisChain)
		}
		f.Relations = append(f.Relations, rel)
	}
	// The caller's commitment hasher validates closed keys, producer, metadata
	// JSON/hash, revisions, disposition and canonical relation contents.
	return p, f, ctx.Err()
}

func walkErasureBasisChainCommit(ctx context.Context, tx *sql.Tx, c erasureBasisChainCommit, maxBytes, maxRelations int64, visit func(erasureBasisFactPosition, erasureBasisSourceFact) error) error {
	h, err := beginErasureBasisCommitHash(ctx, c.Header)
	if err != nil {
		return err
	}
	var count, maxord, rels, chunks int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(ordinal),0),coalesce(sum(chunk_count),0) FROM erasure_basis_facts WHERE sequence=?`, c.Header.Sequence).Scan(&count, &maxord, &chunks); err != nil {
		return err
	}
	if count != c.Facts || maxord != count {
		return errErasureBasisChain
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_relations WHERE sequence=?`, c.Header.Sequence).Scan(&rels); err != nil {
		return err
	}
	if rels != c.Relations {
		return errErasureBasisChain
	}
	var actualChunks int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_basis_chunks WHERE sequence=?`, c.Header.Sequence).Scan(&actualChunks); err != nil {
		return err
	}
	if actualChunks != chunks {
		return errErasureBasisChain
	}
	for ord := int64(1); ord <= count; ord++ {
		p, f, e := readErasureBasisChainFact(ctx, tx, c.Header.Sequence, ord, maxBytes, maxRelations)
		if e != nil {
			return e
		}
		if e = h.appendFact(ctx, p, f); e != nil {
			return e
		}
		if visit != nil {
			if e = visit(p, f); e != nil {
				return e
			}
		}
	}
	digest, facts, relations, err := h.finish(ctx)
	if err != nil {
		return err
	}
	if digest != c.Digest || facts != c.Facts || relations != c.Relations {
		return errErasureBasisChain
	}
	return ctx.Err()
}
func compareErasureBasisChainFact(ctx context.Context, tx *sql.Tx, seq int64, p erasureBasisFactPosition, f erasureBasisSourceFact, maxBytes, maxRelations int64) error {
	q, g, err := readErasureBasisChainFact(ctx, tx, seq, p.Ordinal, maxBytes, maxRelations)
	if err != nil {
		return err
	}
	if p != q || f.Family != g.Family || f.NativeKey != g.NativeKey || f.NativeRevision != g.NativeRevision || f.MetadataHash != g.MetadataHash || !bytes.Equal(f.Metadata, g.Metadata) || !slices.Equal(f.Relations, g.Relations) {
		return errErasureBasisChain
	}
	return nil
}
func insertErasureBasisChainFact(ctx context.Context, tx *sql.Tx, seq int64, p erasureBasisFactPosition, f erasureBasisSourceFact) error {
	for offset := 0; offset < len(f.Metadata); offset += 4096 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_basis_chunks VALUES(?,?,?,?)`, seq, p.Ordinal, offset/4096+1, f.Metadata[offset:min(offset+4096, len(f.Metadata))]); err != nil {
			return err
		}
	}
	for i, r := range f.Relations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_basis_relations VALUES(?,?,?,?,?,?,?)`, seq, p.Ordinal, i+1, r.Predicate, r.TargetFamily, r.TargetNativeKey, r.TargetRevision); err != nil {
			return err
		}
	}
	var ps, po any
	if p.PriorSequence != 0 {
		ps = p.PriorSequence
		po = p.PriorOrdinal
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO erasure_basis_facts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, seq, p.Ordinal, f.Family, f.NativeKey, p.FactVersion, ps, po, p.ProducerKind, p.ProducerKey, f.NativeRevision, p.Disposition, len(f.Metadata), (len(f.Metadata)+4095)/4096, f.MetadataHash)
	return err
}
func addErasureBasisChainCost(c *erasureBasisPublicationCost, p erasureBasisFactPosition, f erasureBasisSourceFact) error {
	add := func(dst *int64, n int64) error {
		if n < 0 || *dst > math.MaxInt64-n {
			return errErasureBasisChain
		}
		*dst += n
		return nil
	}
	for _, a := range []struct {
		dst *int64
		n   int64
	}{{&c.Facts, 1}, {&c.Relations, int64(len(f.Relations))}, {&c.MetadataBytes, int64(len(f.Metadata))}, {&c.Chunks, int64((len(f.Metadata) + 4095) / 4096)}, {&c.ReferenceBytes, int64(len(f.Family) + len(f.NativeKey) + len(p.ProducerKind) + len(p.ProducerKey) + len(p.Disposition) + len(f.MetadataHash))}} {
		if err := add(a.dst, a.n); err != nil {
			return err
		}
	}
	for _, r := range f.Relations {
		if err := add(&c.ReferenceBytes, int64(len(r.Predicate)+len(r.TargetFamily)+len(r.TargetNativeKey))); err != nil {
			return err
		}
	}
	return nil
}
