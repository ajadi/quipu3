package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

var errErasureBasisCommitment = errors.New("invalid erasure basis commitment")

// This is a representation codec, not an admission or enrollment capability.
// The transaction publisher must derive facts through closed native adapters,
// admit the complete candidate, and prove writer coverage before sealing it.
type erasureBasisCommitHeader struct {
	Sequence      int64  `json:"sequence"`
	CoreID        string `json:"core_id"`
	SchemaVersion int64  `json:"schema_version"`
	RuleVersion   int64  `json:"rule_version"`
	SourceEpoch   int64  `json:"source_epoch"`
	Mode          string `json:"mode"`
	PreviousHash  string `json:"previous_hash"`
}

type erasureBasisFactPosition struct {
	Ordinal       int64  `json:"ordinal"`
	FactVersion   int64  `json:"fact_version"`
	PriorSequence int64  `json:"prior_sequence"`
	PriorOrdinal  int64  `json:"prior_ordinal"`
	ProducerKind  string `json:"producer_kind"`
	ProducerKey   string `json:"producer_key"`
	Disposition   string `json:"disposition"`
}

// The hash is framed with domain-separated newline-delimited canonical JSON.
// JSON escapes embedded newlines, so frame boundaries are unambiguous. Large
// metadata is committed by its exact byte hash/count and 4096-byte chunk count;
// it is never copied into a second full catalog-sized in-memory envelope.
type erasureBasisCommitHasher struct {
	hash      hash.Hash
	header    erasureBasisCommitHeader
	facts     int64
	relations int64
	closed    bool
}

func beginErasureBasisCommitHash(ctx context.Context, header erasureBasisCommitHeader) (*erasureBasisCommitHasher, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if header.Sequence < 1 || !canonicalCutoverID(header.CoreID) || header.SchemaVersion < 65 || header.RuleVersion != 1 || header.SourceEpoch < 1 || !validSHA256(header.PreviousHash) ||
		(header.Sequence == 1 && (header.Mode != "bootstrap" || header.PreviousHash != strings.Repeat("0", 64))) ||
		(header.Sequence > 1 && header.Mode != "transition") {
		return nil, errErasureBasisCommitment
	}
	h := &erasureBasisCommitHasher{hash: sha256.New(), header: header}
	_, _ = h.hash.Write([]byte("quipu.erasure-basis.commit.v1\n"))
	if err := h.frame(header); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *erasureBasisCommitHasher) frame(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, _ = h.hash.Write(raw)
	_, _ = h.hash.Write([]byte{'\n'})
	return nil
}

func compareErasureBasisRelations(a, b erasureBasisSourceRelation) int {
	if n := strings.Compare(a.Predicate, b.Predicate); n != 0 {
		return n
	}
	if n := strings.Compare(a.TargetFamily, b.TargetFamily); n != 0 {
		return n
	}
	if n := strings.Compare(a.TargetNativeKey, b.TargetNativeKey); n != 0 {
		return n
	}
	if a.TargetRevision < b.TargetRevision {
		return -1
	}
	if a.TargetRevision > b.TargetRevision {
		return 1
	}
	return 0
}

func (h *erasureBasisCommitHasher) appendFact(ctx context.Context, position erasureBasisFactPosition, fact erasureBasisSourceFact) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || h.closed || h.facts == math.MaxInt64 || position.Ordinal != h.facts+1 || position.FactVersion < 1 || fact.NativeRevision < 0 ||
		(position.PriorSequence == 0) != (position.PriorOrdinal == 0) || position.PriorSequence < 0 || position.PriorOrdinal < 0 ||
		(position.PriorSequence == 0 && position.FactVersion != 1) || (position.PriorSequence > 0 && (position.PriorSequence >= h.header.Sequence || position.FactVersion < 2)) ||
		!slices.Contains([]string{"bootstrap", "insert", "replace", "tombstone", "redact", "import", "restore"}, position.ProducerKind) ||
		!slices.Contains([]string{"live", "tombstone"}, position.Disposition) || (h.header.Mode == "bootstrap") != (position.ProducerKind == "bootstrap") {
		return errErasureBasisCommitment
	}
	if _, err := decodeErasureBasisNativeKey(ctx, fact.Family, fact.NativeKey); err != nil {
		return err
	}
	// A producer may be a native command/event in a different family. This
	// representation layer binds its exact JSON-array bytes, without asserting a PK shape
	// or provenance. The closed publisher must prove the producer equation.
	if len(position.ProducerKey) < 1 || len(position.ProducerKey) > 2048 || !utf8.ValidString(position.ProducerKey) || strings.ContainsRune(position.ProducerKey, 0) {
		return errErasureBasisCommitment
	}
	producerJSON := strings.TrimSpace(position.ProducerKey)
	if !json.Valid([]byte(producerJSON)) || producerJSON[0] != '[' {
		return errErasureBasisCommitment
	}
	if !json.Valid(fact.Metadata) || !utf8.Valid(fact.Metadata) || !validSHA256(fact.MetadataHash) {
		return errErasureBasisCommitment
	}
	digest := sha256.Sum256(fact.Metadata)
	if hex.EncodeToString(digest[:]) != fact.MetadataHash || int64(len(fact.Relations)) > math.MaxInt64-h.relations {
		return errErasureBasisCommitment
	}
	relations := slices.Clone(fact.Relations)
	slices.SortFunc(relations, compareErasureBasisRelations)
	for i, relation := range relations {
		if len(relation.Predicate) < 1 || len(relation.Predicate) > 64 || !utf8.ValidString(relation.Predicate) || strings.ContainsRune(relation.Predicate, 0) || relation.TargetRevision < 0 ||
			(i > 0 && compareErasureBasisRelations(relations[i-1], relation) == 0) {
			return errErasureBasisCommitment
		}
		if _, err := decodeErasureBasisNativeKey(ctx, relation.TargetFamily, relation.TargetNativeKey); err != nil {
			return err
		}
	}
	// Validate everything before changing the stream: rejected appends cannot
	// leave a partial hash that appears to cover a different valid fact set.
	if err := ctx.Err(); err != nil {
		return err
	}
	bytes := int64(len(fact.Metadata))
	chunks := bytes / 4096
	if bytes%4096 != 0 {
		chunks++
	}
	frame := struct {
		Position      erasureBasisFactPosition `json:"position"`
		Family        string                   `json:"family"`
		NativeKey     string                   `json:"native_key"`
		Revision      int64                    `json:"native_revision"`
		Bytes         int64                    `json:"byte_count"`
		Chunks        int64                    `json:"chunk_count"`
		MetadataHash  string                   `json:"metadata_hash"`
		RelationCount int64                    `json:"relation_count"`
	}{position, fact.Family, fact.NativeKey, fact.NativeRevision, bytes, chunks, fact.MetadataHash, int64(len(relations))}
	if err := h.frame(frame); err != nil {
		return err
	}
	for _, relation := range relations {
		if err := h.frame(relation); err != nil {
			return err
		}
	}
	h.facts++
	h.relations += int64(len(relations))
	return nil
}

func (h *erasureBasisCommitHasher) finish(ctx context.Context) (string, int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, 0, err
	}
	if h == nil || h.closed {
		return "", 0, 0, errErasureBasisCommitment
	}
	if err := h.frame(struct {
		Facts     int64 `json:"fact_count"`
		Relations int64 `json:"relation_count"`
	}{h.facts, h.relations}); err != nil {
		return "", 0, 0, err
	}
	h.closed = true
	return hex.EncodeToString(h.hash.Sum(nil)), h.facts, h.relations, nil
}
