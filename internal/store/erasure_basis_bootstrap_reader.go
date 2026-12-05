package store

import (
	"context"
	"database/sql"
	"math"
)

// A reader pins one independently committed retained snapshot. It proves the
// retained representation against a private expected cut, not writer enrollment.
// Each fact's allocations are admitted by explicit caller budgets. Verification
// streams the entire cut without imposing a lifetime fact/history quota.
type erasureBasisBootstrapReader struct {
	tx                     *sql.Tx
	summary                erasureBasisBootstrapSummary
	maxBytes, maxRelations int64
	closed                 bool
}

func (c *erasureBasisRetainedBootstrapCut) openReader(ctx context.Context, maxBytes, maxRelations int64) (*erasureBasisBootstrapReader, error) {
	if ctx == nil || c == nil || c.store == nil || c.store.db == nil || maxBytes < 1 || maxRelations < 0 || maxRelations > int64(math.MaxInt) {
		return nil, errErasureBasisBootstrap
	}
	tx, err := c.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	r := &erasureBasisBootstrapReader{tx: tx, summary: c.summary, maxBytes: maxBytes, maxRelations: maxRelations}
	if err = r.verify(ctx, c); err != nil {
		tx.Rollback()
		return nil, err
	}
	return r, nil
}
func (r *erasureBasisBootstrapReader) Close() error {
	if r == nil || r.closed {
		return errErasureBasisBootstrap
	}
	r.closed = true
	return r.tx.Rollback()
}
func (r *erasureBasisBootstrapReader) readOrdinal(ctx context.Context, ordinal int64) (erasureBasisSourceFact, error) {
	var f erasureBasisSourceFact
	if ctx == nil || r == nil || r.closed || r.tx == nil || ordinal < 1 {
		return f, errErasureBasisBootstrap
	}
	var bytes, relations int64
	// Scalar preflight precedes reading any retained variable-sized value.
	var familyBytes, keyBytes, hashBytes int64
	err := r.tx.QueryRowContext(ctx, `SELECT byte_count,relation_count,length(CAST(family AS BLOB)),length(CAST(native_key AS BLOB)),length(CAST(metadata_hash AS BLOB)) FROM cut_facts WHERE ordinal=?`, ordinal).Scan(&bytes, &relations, &familyBytes, &keyBytes, &hashBytes)
	if err != nil {
		return f, err
	}
	if bytes < 1 || bytes > r.maxBytes || bytes > int64(math.MaxInt) || relations < 0 || relations > r.maxRelations || familyBytes < 1 || familyBytes > 64 || keyBytes < 1 || keyBytes > 2048 || hashBytes != 64 {
		return f, errErasureBasisBootstrap
	}
	err = r.tx.QueryRowContext(ctx, `SELECT family,native_key,native_revision,metadata_hash FROM cut_facts WHERE ordinal=?`, ordinal).Scan(&f.Family, &f.NativeKey, &f.NativeRevision, &f.MetadataHash)
	if err != nil {
		return f, err
	}
	if _, err = decodeErasureBasisNativeKey(ctx, f.Family, f.NativeKey); err != nil {
		return f, err
	}
	var chunks, count, total, maximum int64
	chunks = 1 + (bytes-1)/4096
	err = r.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(length(bytes)),0),coalesce(max(length(bytes)),0) FROM cut_chunks WHERE ordinal=?`, ordinal).Scan(&count, &total, &maximum)
	if err != nil {
		return f, err
	}
	if count != chunks || total != bytes || maximum > 4096 {
		return f, errErasureBasisBootstrap
	}
	f.Metadata = make([]byte, 0, int(bytes))
	for i := int64(1); i <= chunks; i++ {
		var size int64
		if err = r.tx.QueryRowContext(ctx, `SELECT length(bytes) FROM cut_chunks WHERE ordinal=? AND chunk=?`, ordinal, i).Scan(&size); err != nil {
			return f, err
		}
		want := min(int64(4096), bytes-int64(len(f.Metadata)))
		if size != want {
			return f, errErasureBasisBootstrap
		}
		var part []byte
		if err = r.tx.QueryRowContext(ctx, `SELECT bytes FROM cut_chunks WHERE ordinal=? AND chunk=?`, ordinal, i).Scan(&part); err != nil {
			return f, err
		}
		f.Metadata = append(f.Metadata, part...)
	}
	if knowledgeHash(f.Metadata) != f.MetadataHash {
		return f, errErasureBasisBootstrap
	}
	if err = r.tx.QueryRowContext(ctx, `SELECT count(*) FROM cut_relations WHERE ordinal=?`, ordinal).Scan(&count); err != nil {
		return f, err
	}
	if count != relations {
		return f, errErasureBasisBootstrap
	}
	for i := int64(1); i <= relations; i++ {
		var p, t, k int64
		if err = r.tx.QueryRowContext(ctx, `SELECT length(CAST(predicate AS BLOB)),length(CAST(target_family AS BLOB)),length(CAST(target_native_key AS BLOB)) FROM cut_relations WHERE ordinal=? AND relation=?`, ordinal, i).Scan(&p, &t, &k); err != nil {
			return f, err
		}
		if p < 1 || p > 64 || t < 1 || t > 64 || k < 1 || k > 2048 {
			return f, errErasureBasisBootstrap
		}
		var rel erasureBasisSourceRelation
		if err = r.tx.QueryRowContext(ctx, `SELECT predicate,target_family,target_native_key,target_revision FROM cut_relations WHERE ordinal=? AND relation=?`, ordinal, i).Scan(&rel.Predicate, &rel.TargetFamily, &rel.TargetNativeKey, &rel.TargetRevision); err != nil {
			return f, err
		}
		if _, err = decodeErasureBasisNativeKey(ctx, rel.TargetFamily, rel.TargetNativeKey); err != nil {
			return f, err
		}
		f.Relations = append(f.Relations, rel)
	}
	return f, nil
}
func (r *erasureBasisBootstrapReader) verify(ctx context.Context, c *erasureBasisRetainedBootstrapCut) error {
	if err := validateErasureBasisBootstrapStore(ctx, r.tx); err != nil {
		return err
	}
	if err := c.checkHeader(ctx, r.tx); err != nil {
		return err
	}
	families := erasureBasisCaptureFamilies()
	if len(families) != r.summary.Families {
		return errErasureBasisBootstrap
	}
	var cost erasureBasisBootstrapCost
	for i, family := range families {
		var count int64
		if err := r.tx.QueryRowContext(ctx, `SELECT count(*) FROM cut_facts WHERE family=?`, family).Scan(&count); err != nil {
			return err
		}
		if err := bootstrapExact(ctx, r.tx, `SELECT count(*) FROM cut_families WHERE ordinal=? AND family=? AND facts=?`, i+1, family, count); err != nil {
			return err
		}
	}
	hasher, err := beginErasureBasisCommitHash(ctx, r.summary.Header)
	if err != nil {
		return err
	}
	for cost.Facts < r.summary.Cost.Facts {
		ordinal := cost.Facts + 1
		f, e := r.readOrdinal(ctx, ordinal)
		if e != nil {
			return e
		}
		pos := erasureBasisFactPosition{Ordinal: ordinal, FactVersion: 1, ProducerKind: "bootstrap", ProducerKey: f.NativeKey, Disposition: "live"}
		if err = hasher.appendFact(ctx, pos, f); err != nil {
			return err
		}
		b, n := int64(len(f.Metadata)), int64(len(f.Relations))
		chunks := 1 + (b-1)/4096
		if b > math.MaxInt64-cost.MetadataBytes || n > math.MaxInt64-cost.Relations || chunks > math.MaxInt64-cost.Chunks {
			return errErasureBasisBootstrap
		}
		cost.Facts++
		cost.MetadataBytes += b
		cost.Relations += n
		cost.Chunks += chunks
	}
	digest, facts, relations, err := hasher.finish(ctx)
	if err != nil {
		return err
	}
	if digest != r.summary.Digest || cost != r.summary.Cost || facts != cost.Facts || relations != cost.Relations {
		return errErasureBasisBootstrap
	}
	for _, v := range []struct {
		table string
		n     int64
	}{{"cut_header", 1}, {"cut_families", int64(len(families))}, {"cut_facts", cost.Facts}, {"cut_chunks", cost.Chunks}, {"cut_relations", cost.Relations}} {
		var count int64
		if err = r.tx.QueryRowContext(ctx, `SELECT count(*) FROM `+v.table).Scan(&count); err != nil {
			return err
		}
		if count != v.n {
			return errErasureBasisBootstrap
		}
	}
	return nil
}
func (r *erasureBasisBootstrapReader) ReadFact(ctx context.Context, family, key string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if ctx == nil || r == nil || r.closed {
		return zero, errErasureBasisBootstrap
	}
	if _, err := decodeErasureBasisNativeKey(ctx, family, key); err != nil {
		return zero, err
	}
	var ordinal int64
	if err := r.tx.QueryRowContext(ctx, `SELECT ordinal FROM cut_facts WHERE family=? AND native_key=?`, family, key).Scan(&ordinal); err != nil {
		return zero, err
	}
	return r.readOrdinal(ctx, ordinal)
}
