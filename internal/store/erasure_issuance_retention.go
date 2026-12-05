package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Independent retention representation only. Neither the native seal nor a
// successful copy establishes original owner authority or catalog completeness.
// The journal receipt must NOT be appended/acked until the independently retained
// basis chain and the original typed issuer witness have also been verified.
var errErasureOriginalUnavailable = errors.New("original erasure issuance unavailable")

type erasureOriginalAnchor struct {
	Version       int64  `json:"version"`
	BasisSequence int64  `json:"basis_sequence"`
	BasisHash     string `json:"basis_hash"`
	IssuanceHash  string `json:"issuance_hash"`
}

type erasureOriginalHeader struct {
	ReceiptID          string `json:"receipt_id"`
	Version            int64  `json:"version"`
	BasisSequence      int64  `json:"basis_sequence"`
	BasisHash          string `json:"basis_hash"`
	SourceEpoch        int64  `json:"source_epoch"`
	Principal          string `json:"principal"`
	CommandFingerprint string `json:"command_fingerprint"`
	ClosureFingerprint string `json:"closure_fingerprint"`
	Intent             []byte `json:"intent"`
	ComponentCount     int64  `json:"component_count"`
	IssuanceHash       string `json:"issuance_hash"`
}

type erasureOriginalComponent struct {
	Component  int64  `json:"component"`
	Kind       string `json:"kind"`
	ByteCount  int64  `json:"byte_count"`
	ChunkCount int64  `json:"chunk_count"`
	Hash       string `json:"hash"`
}

// The sink owns a private journal transaction and its immutable, exact-schema
// v2 tables. It must reject conflicting retries/REPLACE and seal atomically only
// after these bytes, independently retained basis and envelope are all present.
// No caller capability/Decision is accepted here. Admission sees each original
// byte chunk before its first durable insert, in addition to the full descriptor
// candidate. Failure requires rollback of the entire journal transaction.
type erasureOriginalRetentionSink interface {
	RetainOriginalChunk(context.Context, string, int64, int64, []byte) error
	RetainOriginalComponent(context.Context, string, erasureOriginalComponent) error
	RetainOriginalHeader(context.Context, erasureOriginalHeader) error
}

// readErasureOriginalHeader distinguishes absent legacy proof from damaged
// present proof. Both fail closed to historical authority; sql.ErrNoRows is the
// explicit legacy/Pending result, not permission to synthesize an issuance.
func readErasureOriginalHeader(ctx context.Context, q erasureJournalQuerier, receiptID string) (erasureOriginalHeader, error) {
	var h erasureOriginalHeader
	if err := ctx.Err(); err != nil {
		return h, err
	}
	if !canonicalCutoverID(receiptID) {
		return h, errErasureOriginalUnavailable
	}
	var present, bounded bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuances WHERE receipt_id=?),
 NOT EXISTS(SELECT 1 FROM erasure_issuances WHERE receipt_id=? AND
 (version!=1 OR basis_sequence<1 OR source_epoch<1 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256
 OR length(basis_hash)!=64 OR length(command_fingerprint)!=64 OR length(closure_fingerprint)!=64
 OR length(issuance_hash)!=64 OR length(intent) NOT BETWEEN 1 AND 8192 OR component_count NOT IN (3,4)))`, receiptID, receiptID).Scan(&present, &bounded)
	if err != nil {
		return h, err
	}
	if !present {
		return h, sql.ErrNoRows
	}
	if !bounded {
		return h, errErasureOriginalUnavailable
	}
	err = q.QueryRowContext(ctx, `SELECT receipt_id,version,basis_sequence,basis_hash,source_epoch,principal,
 command_fingerprint,closure_fingerprint,intent,component_count,issuance_hash FROM erasure_issuances WHERE receipt_id=?`, receiptID).
		Scan(&h.ReceiptID, &h.Version, &h.BasisSequence, &h.BasisHash, &h.SourceEpoch, &h.Principal,
			&h.CommandFingerprint, &h.ClosureFingerprint, &h.Intent, &h.ComponentCount, &h.IssuanceHash)
	if err != nil {
		return erasureOriginalHeader{}, err
	}
	if !scopepolicy.Text(h.Principal) || !validSHA256(h.BasisHash) || !validSHA256(h.CommandFingerprint) ||
		!validSHA256(h.ClosureFingerprint) || !validSHA256(h.IssuanceHash) || !json.Valid(h.Intent) {
		return erasureOriginalHeader{}, errErasureOriginalUnavailable
	}
	// Binding to the actual immutable receipt and pre-barrier basis, not a current
	// head or retry Resolve output. This does not replay Snapshot.Resolve.
	if h.SourceEpoch == math.MaxInt64 {
		return erasureOriginalHeader{}, errErasureOriginalUnavailable
	}
	var bound bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_receipts r JOIN erasure_basis_commits b ON b.sequence=?
 WHERE r.receipt_id=? AND b.commit_hash=? AND b.source_epoch=? AND r.core_id=b.core_id
 AND r.principal=? AND r.command_fingerprint=? AND r.closure_fingerprint=? AND r.policy_epoch=?)`,
		h.BasisSequence, h.ReceiptID, h.BasisHash, h.SourceEpoch, h.Principal, h.CommandFingerprint, h.ClosureFingerprint, h.SourceEpoch+1).Scan(&bound)
	if err != nil {
		return erasureOriginalHeader{}, err
	}
	if !bound {
		return erasureOriginalHeader{}, errErasureOriginalUnavailable
	}
	return h, nil
}

func erasureOriginalComponents(ctx context.Context, q erasureJournalQuerier, h erasureOriginalHeader) ([]erasureOriginalComponent, error) {
	var result []erasureOriginalComponent
	seen := map[string]bool{}
	for next := int64(1); next <= h.ComponentCount; next++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var bounded bool
		err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuance_components WHERE receipt_id=? AND component=?
 AND length(CAST(kind AS BLOB)) BETWEEN 1 AND 32 AND byte_count>0 AND chunk_count>0 AND length(component_hash)=64)`, h.ReceiptID, next).Scan(&bounded)
		if err != nil {
			return nil, err
		}
		if !bounded {
			return nil, errErasureOriginalUnavailable
		}
		c := erasureOriginalComponent{Component: next}
		if err = q.QueryRowContext(ctx, `SELECT kind,byte_count,chunk_count,component_hash FROM erasure_issuance_components WHERE receipt_id=? AND component=?`, h.ReceiptID, next).Scan(&c.Kind, &c.ByteCount, &c.ChunkCount, &c.Hash); err != nil {
			return nil, err
		}
		if seen[c.Kind] || !validSHA256(c.Hash) || c.ChunkCount > c.ByteCount || c.ChunkCount < (c.ByteCount-1)/4096+1 {
			return nil, errErasureOriginalUnavailable
		}
		switch c.Kind {
		case "owner_origin", "write_decision", "get_decision", "composition_origin":
		default:
			return nil, errErasureOriginalUnavailable
		}
		seen[c.Kind] = true
		result = append(result, c)
	}
	var extra bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuance_components WHERE receipt_id=? AND (component<1 OR component>?))`, h.ReceiptID, h.ComponentCount).Scan(&extra); err != nil {
		return nil, err
	}
	if extra || !seen["owner_origin"] || !seen["write_decision"] || !seen["get_decision"] || (h.ComponentCount == 4) != seen["composition_origin"] {
		return nil, errErasureOriginalUnavailable
	}
	return result, nil
}

// Each read allocates at most one native 4096-byte chunk after a scalar PK
// preflight. There is no lifetime component-size cap; the native source TX and
// context pin/limit the complete copy. This is NOT a <=64-row worker-page API.
func walkErasureOriginalComponent(ctx context.Context, q erasureJournalQuerier, h erasureOriginalHeader, c erasureOriginalComponent, visit func(int64, []byte) error) error {
	var extra bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuance_chunks WHERE receipt_id=? AND component=? AND (chunk<1 OR chunk>?))`, h.ReceiptID, c.Component, c.ChunkCount).Scan(&extra); err != nil {
		return err
	}
	if extra {
		return errErasureOriginalUnavailable
	}
	digest := sha256.New()
	var total int64
	for next := int64(1); ; next++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var size int64
		if err := q.QueryRowContext(ctx, `SELECT length(bytes) FROM erasure_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=?`, h.ReceiptID, c.Component, next).Scan(&size); err != nil {
			return err
		}

		if size < 1 || size > 4096 || size > c.ByteCount-total {
			return errErasureOriginalUnavailable
		}
		var raw []byte
		if err := q.QueryRowContext(ctx, `SELECT bytes FROM erasure_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=?`, h.ReceiptID, c.Component, next).Scan(&raw); err != nil {
			return err
		}
		if int64(len(raw)) != size {
			return errErasureOriginalUnavailable
		}
		total += size
		_, _ = digest.Write(raw)
		if visit != nil {
			if err := visit(next, raw); err != nil {
				return err
			}
		}
		// Do not increment MaxInt64 after the final legal native ordinal.
		if next == c.ChunkCount {
			break
		}
	}
	if total != c.ByteCount || hex.EncodeToString(digest.Sum(nil)) != c.Hash {
		return errErasureOriginalUnavailable
	}
	return nil
}

func retainErasureOriginalIssuance(ctx context.Context, source *sql.Tx, receiptID string, sink erasureOriginalRetentionSink, admit scopepolicy.Admission) (erasureOriginalAnchor, error) {
	var anchor erasureOriginalAnchor
	if source == nil || sink == nil || admit == nil {
		return anchor, errErasureOriginalUnavailable
	}
	h, err := readErasureOriginalHeader(ctx, source, receiptID)
	if err != nil {
		return anchor, err
	}
	components, err := erasureOriginalComponents(ctx, source, h)
	if err != nil {
		return anchor, err
	}
	commitment, err := beginErasureIssuanceHash(ctx, h)
	if err != nil {
		return anchor, err
	}
	for _, c := range components {
		if err = commitment.appendComponent(ctx, c); err != nil {
			return anchor, err
		}
	}
	issuanceHash, err := commitment.finish(ctx)
	if err != nil {
		return anchor, err
	}
	if issuanceHash != h.IssuanceHash {
		return anchor, errErasureOriginalUnavailable
	}
	// Validate every original component before any independent insert. A second
	// traversal is over the SAME pinned native TX; no live read replaces it.
	for _, c := range components {
		if err = walkErasureOriginalComponent(ctx, source, h, c, nil); err != nil {
			return anchor, err
		}
	}
	if err = admitAuthorization(ctx, admit, struct {
		Header     erasureOriginalHeader      `json:"original_header"`
		Components []erasureOriginalComponent `json:"original_components"`
	}{h, components}); err != nil {
		return anchor, err
	}
	for _, c := range components {
		err = walkErasureOriginalComponent(ctx, source, h, c, func(chunk int64, raw []byte) error {
			candidate := struct {
				ReceiptID string `json:"receipt_id"`
				Component int64  `json:"component"`
				Chunk     int64  `json:"chunk"`
				Bytes     []byte `json:"original_bytes"`
			}{h.ReceiptID, c.Component, chunk, raw}
			if err := admitAuthorization(ctx, admit, candidate); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return sink.RetainOriginalChunk(ctx, h.ReceiptID, c.Component, chunk, raw)
		})
		if err != nil {
			return anchor, err
		}
		if err = ctx.Err(); err != nil {
			return anchor, err
		}
		if err = sink.RetainOriginalComponent(ctx, h.ReceiptID, c); err != nil {
			return anchor, err
		}
	}
	if err = ctx.Err(); err != nil {
		return anchor, err
	}
	if err = sink.RetainOriginalHeader(ctx, h); err != nil {
		return anchor, err
	}
	if err = ctx.Err(); err != nil {
		return anchor, err
	}
	return erasureOriginalAnchor{h.Version, h.BasisSequence, h.BasisHash, h.IssuanceHash}, nil
}
