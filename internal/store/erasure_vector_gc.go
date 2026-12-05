package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const erasureVectorGCPending = `FROM (
	SELECT DISTINCT o.receipt_id,m.copy_revision AS generation_id
	FROM erasure_atom_redactions m JOIN erasure_objects o
	ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision
	WHERE o.receipt_id=? AND m.copy_kind='atom_vec') g
	WHERE NOT EXISTS(SELECT 1 FROM erasure_vector_scrubs c
	WHERE c.receipt_id=g.receipt_id AND c.generation_id=g.generation_id AND c.complete=1)`

// sqlite-vec 0.1.6 leaves deleted bytes in allocated chunk blobs. Reclaim only
// invalid slots, after trusted owner/WritePolicy admission, without hydrating
// valid vectors. Cursors cover a fixed chunk cohort and survive bounded retries.
func (s *Store) erasureVectorGC(parent context.Context, principal string, selector *scopepolicy.Selector, commandID string,
	owner erasureOwner, admit scopepolicy.Admission) (erasurePayloadGCProgress, error) {
	return s.erasurePayloadGC(parent, principal, selector, commandID, owner, admit, erasureGCWorker{
		operation: "erasure_vector_gc", pending: erasureVectorGCPending,
		plan: `WITH selected AS (SELECT m.object_kind,m.object_id,m.object_revision,m.copy_id,m.copy_revision,
			row_number() OVER(PARTITION BY m.copy_revision ORDER BY m.object_id,m.object_revision) AS rank
			FROM erasure_atom_redactions m JOIN erasure_objects o
			ON o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision
			WHERE o.receipt_id=? AND m.copy_kind='atom_vec' AND NOT EXISTS(
			SELECT 1 FROM erasure_vector_scrubs c WHERE c.receipt_id=o.receipt_id AND c.generation_id=m.copy_revision AND c.complete=1))
			SELECT object_kind,object_id,object_revision,'atom_vec',copy_id,copy_revision FROM (
			SELECT object_kind,object_id,object_revision,copy_id,copy_revision FROM selected
			WHERE rank=1 ORDER BY copy_revision LIMIT 128) ORDER BY copy_revision`,
		verify: `SELECT EXISTS(SELECT 1 FROM erasure_atom_copies c WHERE c.receipt_id=? AND c.copy_kind='atom_vec'
			AND NOT EXISTS(SELECT 1 FROM erasure_atom_redactions m
			WHERE m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision))`,
		validate: erasureAtomVectorSeals, step: erasureVectorStep,
	})
}

type erasureVectorCursor struct {
	end, chunk, slots, bytes int64
	offset                   int
}

type erasureVectorChunk struct {
	id           int64
	size         int
	rowids, live []byte
	vectorBytes  sql.NullInt64
}

func (c erasureVectorChunk) validate(dimensions int) error {
	if c.id <= 0 || c.size <= 0 || c.size > 4096 || c.size%8 != 0 ||
		len(c.rowids) != c.size*8 || len(c.live) != c.size/8 || !c.vectorBytes.Valid ||
		c.vectorBytes.Int64 != int64(c.size)*int64(dimensions)*4 {
		return domain.Fail("policy_rejected", "vector chunk geometry is invalid")
	}
	return nil
}

func erasureVectorStep(ctx context.Context, tx *sql.Tx, receipt domain.ErasureReceipt, key erasureGCItem,
	rowBudget int, byteBudget int64) (result erasureGCStep, retErr error) {
	var dimensions, version int
	if err := tx.QueryRowContext(ctx, `SELECT dimensions,vec_index_version FROM embedding_generations WHERE id=?`,
		key.CopyRevision).Scan(&dimensions, &version); err != nil {
		return result, err
	}
	if dimensions <= 0 || dimensions > 131072/4 || version != vecIndexVersion {
		return result, domain.Fail("policy_rejected", "vector reclamation requires the current bounded layout")
	}
	table := vecTable(key.CopyRevision)
	var cursor erasureVectorCursor
	err := tx.QueryRowContext(ctx, `SELECT end_chunk_id,cursor_chunk_id,next_offset,slots_removed,bytes_removed
		FROM erasure_vector_scrubs WHERE receipt_id=? AND generation_id=?`, receipt.ReceiptID, key.CopyRevision).
		Scan(&cursor.end, &cursor.chunk, &cursor.offset, &cursor.slots, &cursor.bytes)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(chunk_id),0) FROM `+table+`_chunks`).Scan(&cursor.end); err != nil {
			return result, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO erasure_vector_scrubs
			(receipt_id,generation_id,end_chunk_id,cursor_chunk_id,next_offset,complete,slots_removed,bytes_removed,updated_at)
			VALUES(?,?,?,0,0,0,0,0,?)`, receipt.ReceiptID, key.CopyRevision, cursor.end,
			max(knowledgeNow().UnixMicro(), receipt.RecordedAt.UnixMicro()))
		result.Changed = err == nil
	}
	if err != nil {
		return result, err
	}
	old := cursor
	complete := cursor.end == 0
	// Metadata work is also bounded. Empty/valid slots advance the cursor without
	// being counted as removed payloads. At most 128 slots are inspected here.
	for scanned := 0; !complete && scanned < erasureGCRows; {
		var chunk erasureVectorChunk
		query := fmt.Sprintf(`SELECT c.chunk_id,c.size,c.rowids,c.validity,length(v.vectors)
			FROM %s_chunks c LEFT JOIN %s_vector_chunks00 v ON v.rowid=c.chunk_id
			WHERE c.chunk_id>=? AND c.chunk_id<=? ORDER BY c.chunk_id LIMIT 1`, table, table)
		if err = tx.QueryRowContext(ctx, query, max(cursor.chunk, 1), cursor.end).
			Scan(&chunk.id, &chunk.size, &chunk.rowids, &chunk.live, &chunk.vectorBytes); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return result, domain.Fail("policy_rejected", "vector reclamation chunk is missing")
			}
			return result, err
		}
		if err = chunk.validate(dimensions); err != nil {
			return result, err
		}
		if chunk.id != cursor.chunk {
			if cursor.chunk != 0 {
				return result, domain.Fail("policy_rejected", "vector reclamation cursor chunk is missing")
			}
			cursor.chunk, cursor.offset = chunk.id, 0
		}
		if cursor.offset > chunk.size {
			return result, domain.Fail("policy_rejected", "vector reclamation offset is invalid")
		}
		for cursor.offset < chunk.size && scanned < erasureGCRows {
			offset := cursor.offset
			rowid := int64(binary.NativeEndian.Uint64(chunk.rowids[offset*8 : (offset+1)*8]))
			live := chunk.live[offset/8]&(1<<uint(offset%8)) != 0
			if rowid < 0 || live && rowid == 0 {
				return result, domain.Fail("policy_rejected", "vector slot identity is invalid")
			}
			if !live {
				// An invalid slot can retain a vector even if its identity was
				// already cleared. Inspect only a boolean, after both admissions.
				var vectorRetained bool
				if err = tx.QueryRowContext(ctx, `SELECT substr(vectors,?,?)!=zeroblob(?) FROM `+table+`_vector_chunks00 WHERE rowid=?`,
					offset*dimensions*4+1, dimensions*4, dimensions*4, chunk.id).Scan(&vectorRetained); err != nil {
					return result, err
				}
				if !vectorRetained && rowid == 0 {
					cursor.offset++
					scanned++
					continue
				}
				bytes := int64(dimensions)*4 + 8
				if result.Rows == rowBudget || result.Bytes+bytes > byteBudget {
					break
				}
				var mapped bool
				if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+`_rowids
					WHERE rowid=? OR chunk_id=? AND chunk_offset=?)`, rowid, chunk.id, offset).Scan(&mapped); err != nil {
					return result, err
				}
				if mapped {
					return result, domain.Fail("policy_rejected", "invalid vector slot still has a live mapping")
				}
				if err = erasureVectorZeroSlot(ctx, tx, table, chunk.id, offset, dimensions); err != nil {
					return result, err
				}
				result.Rows++
				result.Bytes += bytes
			}
			cursor.offset++
			scanned++
		}
		if cursor.offset != chunk.size {
			break
		}
		if cursor.chunk == cursor.end {
			complete = true
			break
		}
		// The next query starts strictly after this fully inspected chunk.
		var next sql.NullInt64
		if err = tx.QueryRowContext(ctx, `SELECT min(chunk_id) FROM `+table+`_chunks WHERE chunk_id>? AND chunk_id<=?`,
			cursor.chunk, cursor.end).Scan(&next); err != nil {
			return result, err
		}
		if !next.Valid {
			return result, domain.Fail("policy_rejected", "vector reclamation chunk cohort is incomplete")
		}
		cursor.chunk, cursor.offset = next.Int64, 0
	}
	if cursor != old || complete || result.Changed {
		if int64(result.Rows) > math.MaxInt64-cursor.slots || result.Bytes > math.MaxInt64-cursor.bytes {
			return result, erasureBound()
		}
		_, err = tx.ExecContext(ctx, `UPDATE erasure_vector_scrubs SET cursor_chunk_id=?,next_offset=?,complete=?,
			slots_removed=slots_removed+?,bytes_removed=bytes_removed+?,updated_at=max(updated_at,?)
			WHERE receipt_id=? AND generation_id=?`, cursor.chunk, cursor.offset, complete, result.Rows, result.Bytes,
			knowledgeNow().UnixMicro(), receipt.ReceiptID, key.CopyRevision)
		if err != nil {
			return result, err
		}
		result.Changed = true
	}
	return result, nil
}

func erasureVectorZeroSlot(ctx context.Context, tx *sql.Tx, table string, chunk int64, offset, dimensions int) error {
	for _, field := range []struct {
		table, column, key string
		width              int
	}{
		{table + "_vector_chunks00", "vectors", "rowid", dimensions * 4},
		{table + "_chunks", "rowids", "chunk_id", 8},
	} {
		prefix := offset * field.width
		query := fmt.Sprintf(`UPDATE %s SET %s=CAST(substr(%s,1,?)||zeroblob(?)||substr(%s,?) AS BLOB) WHERE %s=?`,
			field.table, field.column, field.column, field.column, field.key)
		updated, err := tx.ExecContext(ctx, query, prefix, field.width, prefix+field.width+1, chunk)
		if err != nil {
			return err
		}
		rows, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return domain.Fail("policy_rejected", "vector reclamation chunk update is incomplete")
		}
	}
	return nil
}
