package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// persistErasureOriginalAttempt is a private recordErasure publication step,
// never a public issuer or an enrollment installer. The caller owns the SQL
// transaction, authority lock, armed access cohort and complete enrolled cut.
// Call after full erasure candidate admission, BEFORE erasurePublish advances
// source E to receipt E+1; then publish the final catalog transition in that same
// transaction. Every error requires caller rollback. This helper never commits.
//
// A representation seal alone does not prove the cut's writer coverage, original
// owner authority, independent retention, or permission to acknowledge deletion.
func persistErasureOriginalAttempt(ctx context.Context, tx *sql.Tx, principal string,
	p *erasureSeeds, receipt domain.ErasureReceipt, attempt *erasureOriginalAttempt,
	basisSequence int64, basisHash string, recheck func() error, admit scopepolicy.Admission) (erasureOriginalAnchor, error) {
	var zero erasureOriginalAnchor
	if ctx == nil || tx == nil || p == nil || attempt == nil || recheck == nil || admit == nil ||
		basisSequence < 1 || !validSHA256(basisHash) || len(p.access.decisions) != 2 ||
		p.access.decisions[0] == nil || p.access.decisions[1] == nil {
		return zero, errErasureOriginalUnavailable
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	// Freeze actual mint bytes before invoking admission. No retry Resolve output
	// or caller-supplied owner boolean can stand in for this final-cohort witness.
	original := erasureOriginalAttempt{Owner: bytes.Clone(attempt.Owner), Write: bytes.Clone(attempt.Write), Get: bytes.Clone(attempt.Get)}
	intent := bytes.Clone(p.intent)
	for i, raw := range []json.RawMessage{original.Write, original.Get} {
		actual, err := json.Marshal(p.access.decisions[i].decision)
		if err != nil || !bytes.Equal(actual, raw) {
			return zero, errErasureOriginalUnavailable
		}
	}
	if err := verifyErasureOriginalAttemptReplay(ctx, p.snapshot, principal, intent, receipt, original,
		max(len(original.Write), len(original.Get))); err != nil {
		return zero, err
	}
	h := erasureOriginalHeader{ReceiptID: receipt.ReceiptID, Version: 1, BasisSequence: basisSequence,
		BasisHash: basisHash, SourceEpoch: p.snapshot.Epoch, Principal: principal,
		CommandFingerprint: knowledgeHash(intent), ClosureFingerprint: receipt.ClosureFingerprint,
		Intent: intent, ComponentCount: 3}
	commitment, err := beginErasureIssuanceHash(ctx, h)
	if err != nil {
		return zero, err
	}
	bodies := []json.RawMessage{original.Owner, original.Write, original.Get}
	kinds := []string{"owner_origin", "write_decision", "get_decision"}
	components := make([]erasureOriginalComponent, len(bodies))
	for i, raw := range bodies {
		c := erasureOriginalComponent{Component: int64(i + 1), Kind: kinds[i], ByteCount: int64(len(raw)),
			ChunkCount: int64((len(raw)-1)/4096 + 1), Hash: knowledgeHash(raw)}
		if err = commitment.appendComponent(ctx, c); err != nil {
			return zero, err
		}
		components[i] = c
	}
	if h.IssuanceHash, err = commitment.finish(ctx); err != nil {
		return zero, err
	}
	if err = recheck(); err != nil {
		return zero, err
	}
	// Admit the header, complete descriptors AND all exact decision/origin bytes
	// before the first durable insert. Individual 4096-byte chunks are slices of
	// this frozen admitted candidate; no component lifetime cap is introduced.
	candidate, err := json.Marshal(struct {
		Header     erasureOriginalHeader      `json:"header"`
		Components []erasureOriginalComponent `json:"components"`
		Original   erasureOriginalAttempt     `json:"original_authorization"`
	}{h, components, original})
	if err != nil {
		return zero, err
	}
	if err = admitAuthorization(ctx, admit, json.RawMessage(candidate)); err != nil {
		return zero, err
	}
	if err = recheck(); err != nil {
		return zero, err
	}
	var present, bound bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuances WHERE receipt_id=?),
 EXISTS(SELECT 1 FROM erasure_basis_commits WHERE sequence=? AND commit_hash=? AND source_epoch=? AND core_id=?)`,
		h.ReceiptID, h.BasisSequence, h.BasisHash, h.SourceEpoch, receipt.CoreID).Scan(&present, &bound); err != nil {
		return zero, err
	}
	if !bound {
		return zero, errErasureOriginalUnavailable
	}
	if present {
		// Immutable idempotency also works after receipt publication/epoch advance.
		// The caller must bring retained original bytes, never mint a retry witness.
		if err = matchErasureNativeOriginal(ctx, tx, h, components, bodies); err != nil {
			return zero, err
		}
	} else {
		var ready bool
		if err = tx.QueryRowContext(ctx, `SELECT ?=(SELECT max(sequence) FROM erasure_basis_commits)
 AND ?=(SELECT epoch FROM policy_state)
 AND NOT EXISTS(SELECT 1 FROM erasure_receipts WHERE receipt_id=?)
 AND NOT EXISTS(SELECT 1 FROM erasure_issuance_components WHERE receipt_id=?)
 AND NOT EXISTS(SELECT 1 FROM erasure_issuance_chunks WHERE receipt_id=?)`,
			h.BasisSequence, h.SourceEpoch, h.ReceiptID, h.ReceiptID, h.ReceiptID).Scan(&ready); err != nil {
			return zero, err
		}
		if !ready {
			return zero, errErasureOriginalUnavailable
		}
		for i, raw := range bodies {
			for offset, chunk := 0, int64(1); offset < len(raw); chunk++ {
				end := offset + min(4096, len(raw)-offset)
				if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_issuance_chunks(receipt_id,component,chunk,bytes) VALUES(?,?,?,?)`,
					h.ReceiptID, components[i].Component, chunk, []byte(raw[offset:end])); err != nil {
					return zero, err
				}
				offset = end
			}
			c := components[i]
			if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_issuance_components(receipt_id,component,kind,byte_count,chunk_count,component_hash) VALUES(?,?,?,?,?,?)`,
				h.ReceiptID, c.Component, c.Kind, c.ByteCount, c.ChunkCount, c.Hash); err != nil {
				return zero, err
			}
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_issuances(receipt_id,version,basis_sequence,basis_hash,source_epoch,principal,command_fingerprint,closure_fingerprint,intent,component_count,issuance_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			h.ReceiptID, h.Version, h.BasisSequence, h.BasisHash, h.SourceEpoch, h.Principal,
			h.CommandFingerprint, h.ClosureFingerprint, h.Intent, h.ComponentCount, h.IssuanceHash); err != nil {
			return zero, err
		}
	}
	if err = recheck(); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return erasureOriginalAnchor{Version: 1, BasisSequence: h.BasisSequence, BasisHash: h.BasisHash, IssuanceHash: h.IssuanceHash}, nil
}

func matchErasureNativeOriginal(ctx context.Context, tx *sql.Tx, h erasureOriginalHeader,
	components []erasureOriginalComponent, bodies []json.RawMessage) error {
	var exact bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_issuances
 WHERE receipt_id=? AND version=? AND basis_sequence=? AND basis_hash=? AND source_epoch=? AND principal=?
 AND command_fingerprint=? AND closure_fingerprint=? AND intent=? AND component_count=? AND issuance_hash=?)`,
		h.ReceiptID, h.Version, h.BasisSequence, h.BasisHash, h.SourceEpoch, h.Principal,
		h.CommandFingerprint, h.ClosureFingerprint, h.Intent, h.ComponentCount, h.IssuanceHash).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return errErasureOriginalUnavailable
	}
	actual, err := erasureOriginalComponents(ctx, tx, h)
	if err != nil {
		return err
	}
	for i, c := range actual {
		if c != components[i] {
			return errErasureOriginalUnavailable
		}
		offset := 0
		if err = walkErasureOriginalComponent(ctx, tx, h, c, func(_ int64, raw []byte) error {
			if len(raw) > len(bodies[i])-offset || !bytes.Equal(raw, bodies[i][offset:offset+len(raw)]) {
				return errErasureOriginalUnavailable
			}
			offset += len(raw)
			return nil
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}
