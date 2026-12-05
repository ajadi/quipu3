package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The digest binds representation only. Original owner authority additionally
// requires the Store-minted record path and an independently retained cut.
var errErasureIssuanceCommitment = errors.New("invalid erasure issuance commitment")

type erasureIssuanceHashHeader struct {
	ReceiptID          string          `json:"receipt_id"`
	Version            int64           `json:"version"`
	BasisSequence      int64           `json:"basis_sequence"`
	BasisHash          string          `json:"basis_hash"`
	SourceEpoch        int64           `json:"source_epoch"`
	Principal          string          `json:"principal"`
	CommandFingerprint string          `json:"command_fingerprint"`
	ClosureFingerprint string          `json:"closure_fingerprint"`
	Intent             json.RawMessage `json:"intent"`
	ComponentCount     int64           `json:"component_count"`
}

type erasureIssuanceHasher struct {
	hash       hash.Hash
	count      int64
	components int64
	seen       [4]bool
	closed     bool
}

func beginErasureIssuanceHash(ctx context.Context, h erasureOriginalHeader) (*erasureIssuanceHasher, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !canonicalCutoverID(h.ReceiptID) || h.Version != 1 || h.BasisSequence < 1 ||
		!validSHA256(h.BasisHash) || h.SourceEpoch < 1 || len(h.Principal) < 1 || len(h.Principal) > 256 ||
		!scopepolicy.Text(h.Principal) || !validSHA256(h.CommandFingerprint) || !validSHA256(h.ClosureFingerprint) ||
		len(h.Intent) < 1 || len(h.Intent) > 8192 || !json.Valid(h.Intent) ||
		(h.ComponentCount != 3 && h.ComponentCount != 4) {
		return nil, errErasureIssuanceCommitment
	}
	// Intent bytes are the original canonical operation. Verify its commitment
	// before encoding; never silently normalize a damaged historical command.
	if knowledgeHash(h.Intent) != h.CommandFingerprint {
		return nil, errErasureIssuanceCommitment
	}
	p := erasureIssuanceHashHeader{h.ReceiptID, h.Version, h.BasisSequence, h.BasisHash,
		h.SourceEpoch, h.Principal, h.CommandFingerprint, h.ClosureFingerprint, h.Intent, h.ComponentCount}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	b := &erasureIssuanceHasher{hash: sha256.New(), components: h.ComponentCount}
	_, _ = b.hash.Write([]byte("quipu.erasure-issuance.commit.v1\n"))
	_, _ = b.hash.Write(raw)
	_, _ = b.hash.Write([]byte{'\n'})
	return b, nil
}

func (h *erasureIssuanceHasher) appendComponent(ctx context.Context, c erasureOriginalComponent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || h.closed || h.count >= h.components || c.Component != h.count+1 ||
		c.ByteCount < 1 || c.ChunkCount < 1 || c.ChunkCount > c.ByteCount ||
		c.ChunkCount < (c.ByteCount-1)/4096+1 || !validSHA256(c.Hash) {
		return errErasureIssuanceCommitment
	}
	// Native chunks may be shorter than 4096 bytes. Do not invent a requirement
	// that every non-final chunk is full; the exact streamed bytes bind its hash.
	kinds := [...]string{"owner_origin", "write_decision", "get_decision", "composition_origin"}
	index := -1
	for i, kind := range kinds {
		if c.Kind == kind {
			index = i
			break
		}
	}
	if index < 0 || h.seen[index] || (index == 3 && h.components != 4) {
		return errErasureIssuanceCommitment
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, _ = h.hash.Write(raw)
	_, _ = h.hash.Write([]byte{'\n'})
	h.count++
	h.seen[index] = true
	return nil
}

func (h *erasureIssuanceHasher) finish(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if h == nil || h.closed || h.count != h.components || !h.seen[0] || !h.seen[1] || !h.seen[2] ||
		h.seen[3] != (h.components == 4) {
		return "", errErasureIssuanceCommitment
	}
	h.closed = true
	return hex.EncodeToString(h.hash.Sum(nil)), nil
}
