package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// Nil Issuance preserves the exact legacy envelope bytes. An anchor commits to
// retained original bytes; it is not itself a trusted issuer or basis witness.
type erasureOriginalJournalEnvelope struct {
	Principal          string                 `json:"principal"`
	CommandFingerprint string                 `json:"command_fingerprint"`
	Receipt            domain.ErasureReceipt  `json:"receipt"`
	Issuance           *erasureOriginalAnchor `json:"issuance,omitempty"`
}

func decodeErasureOriginalJournalEnvelope(raw string) (erasureOriginalJournalEnvelope, error) {
	var e erasureOriginalJournalEnvelope
	if len(raw) < 1 || len(raw) > 16384 || json.Unmarshal([]byte(raw), &e) != nil {
		return e, erasureJournalUnavailable()
	}
	legacy, err := json.Marshal(erasureRetainedEnvelope{Principal: e.Principal,
		CommandFingerprint: e.CommandFingerprint, Receipt: e.Receipt})
	if err != nil {
		return e, err
	}
	if _, err = erasureJournalEnvelope(string(legacy)); err != nil {
		return e, err
	}
	if e.Issuance != nil && (e.Issuance.Version != 1 || e.Issuance.BasisSequence < 1 ||
		!validSHA256(e.Issuance.BasisHash) || !validSHA256(e.Issuance.IssuanceHash)) {
		return e, erasureJournalUnavailable()
	}
	canonical, err := json.Marshal(e)
	if err != nil || string(canonical) != raw {
		return e, erasureJournalUnavailable()
	}
	return e, nil
}

// A new journal receives the v2 identity grammar from creation. Existing v1
// identity rows cannot be upgraded by mutating their sealed version; legacy
// journals remain independently recognized by the existing v1 reader.
func erasureOriginalJournalV2Definitions() []string {
	defs := append([]string(nil), erasureJournalDefinitions...)
	defs[0] = strings.Replace(defs[0], "CHECK(version=1)", "CHECK(version=2)", 1)
	return append(defs, erasureOriginalJournalDefinitions()...)
}

// Draft auxiliary representation for an explicitly recognized version-two
// independent journal. Never install these tables into a version-one journal:
// its exact schema recognition intentionally rejects additional definitions.
// No receipt/ACK path is exposed: original basis and trusted issuer verification
// must succeed before the owner can append the anchored receipt in the SAME TX.
func erasureOriginalJournalDefinitions() []string {
	defs := []string{
		`CREATE TABLE erasure_journal_issuances (
 receipt_id TEXT PRIMARY KEY CHECK(length(receipt_id)=36),
 header BLOB NOT NULL CHECK(length(header) BETWEEN 1 AND 16384),
 component_count INTEGER NOT NULL CHECK(component_count IN (3,4))
) STRICT`,
		`CREATE TABLE erasure_journal_issuance_components (
 receipt_id TEXT NOT NULL REFERENCES erasure_journal_issuances(receipt_id) DEFERRABLE INITIALLY DEFERRED,
 component INTEGER NOT NULL CHECK(component BETWEEN 1 AND 4),
 kind TEXT NOT NULL CHECK(kind IN ('owner_origin','write_decision','get_decision','composition_origin')),
 byte_count INTEGER NOT NULL CHECK(byte_count>0),
 chunk_count INTEGER NOT NULL CHECK(chunk_count>0),
 component_hash TEXT NOT NULL CHECK(length(component_hash)=64 AND component_hash NOT GLOB '*[^0-9a-f]*'),
 PRIMARY KEY(receipt_id,component), UNIQUE(receipt_id,kind)
) STRICT`,
		`CREATE TABLE erasure_journal_issuance_chunks (
 receipt_id TEXT NOT NULL, component INTEGER NOT NULL,
 chunk INTEGER NOT NULL CHECK(chunk>0), bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 4096),
 PRIMARY KEY(receipt_id,component,chunk),
 FOREIGN KEY(receipt_id,component) REFERENCES erasure_journal_issuance_components(receipt_id,component) DEFERRABLE INITIALLY DEFERRED
) STRICT`,
	}
	for _, table := range []string{"erasure_journal_issuances", "erasure_journal_issuance_components", "erasure_journal_issuance_chunks"} {
		collision := "receipt_id=NEW.receipt_id"
		if table == "erasure_journal_issuance_components" {
			collision += " AND (component=NEW.component OR kind=NEW.kind)"
		}
		if table == "erasure_journal_issuance_chunks" {
			collision += " AND component=NEW.component AND chunk=NEW.chunk"
		}
		defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_insert BEFORE INSERT ON %s BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM %s WHERE rowid=NEW.rowid OR (%s))
 THEN RAISE(ABORT,'original issuance collision') END;
END`, table, table, table, collision))
		for _, op := range []string{"UPDATE", "DELETE"} {
			defs = append(defs, fmt.Sprintf(`CREATE TRIGGER %s_%s BEFORE %s ON %s BEGIN
 SELECT RAISE(ABORT,'original issuance immutable'); END`, table, op, op, table))
		}
	}
	// Children are inserted before the descriptor/header; committed orphans are
	// rejected by deferred FK. Counts alone do NOT prove SHA or original authority.
	defs = append(defs, `CREATE TRIGGER erasure_journal_original_component_seal BEFORE INSERT ON erasure_journal_issuance_components BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_journal_issuances WHERE receipt_id=NEW.receipt_id)
 OR NEW.chunk_count!=(SELECT count(*) FROM erasure_journal_issuance_chunks WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
 OR NEW.chunk_count!=(SELECT max(chunk) FROM erasure_journal_issuance_chunks WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
 OR NEW.byte_count!=(SELECT sum(length(bytes)) FROM erasure_journal_issuance_chunks WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
 THEN RAISE(ABORT,'original component seal mismatch') END;
END`, `CREATE TRIGGER erasure_journal_original_chunk_seal BEFORE INSERT ON erasure_journal_issuance_chunks BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM erasure_journal_issuance_components WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
 OR NEW.chunk!=(SELECT count(*)+1 FROM erasure_journal_issuance_chunks WHERE receipt_id=NEW.receipt_id AND component=NEW.component)
 THEN RAISE(ABORT,'original chunk seal mismatch') END;
END`, `CREATE TRIGGER erasure_journal_original_header_seal BEFORE INSERT ON erasure_journal_issuances BEGIN
 SELECT CASE WHEN NEW.component_count!=(SELECT count(*) FROM erasure_journal_issuance_components WHERE receipt_id=NEW.receipt_id)
 OR NEW.component_count!=(SELECT max(component) FROM erasure_journal_issuance_components WHERE receipt_id=NEW.receipt_id)
 OR 3!=(SELECT count(*) FROM erasure_journal_issuance_components WHERE receipt_id=NEW.receipt_id AND kind IN ('owner_origin','write_decision','get_decision'))
 THEN RAISE(ABORT,'original header seal mismatch') END;
END`)
	return defs
}

// Constructed only by the journal owner after exact v2 catalog/identity and
// foreign_keys verification. No independent Begin/Commit/Rollback or activation.
type erasureOriginalJournalSink struct{ tx *sql.Tx }

func (s *erasureOriginalJournalSink) RetainOriginalChunk(ctx context.Context, receipt string, component, chunk int64, raw []byte) error {
	if ctx == nil || s == nil || s.tx == nil || len(raw) < 1 || len(raw) > 4096 {
		return errErasureOriginalUnavailable
	}
	var exists, exact bool
	if err := s.tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM erasure_journal_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=?),
 EXISTS(SELECT 1 FROM erasure_journal_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=? AND bytes=?)`,
		receipt, component, chunk, receipt, component, chunk, raw).Scan(&exists, &exact); err != nil {
		return err
	}
	if exists {
		if !exact {
			return errErasureOriginalUnavailable
		}
		return nil
	}
	_, err := s.tx.ExecContext(ctx, `INSERT INTO erasure_journal_issuance_chunks(receipt_id,component,chunk,bytes) VALUES(?,?,?,?)`, receipt, component, chunk, raw)
	return err
}

func (s *erasureOriginalJournalSink) RetainOriginalComponent(ctx context.Context, receipt string, c erasureOriginalComponent) error {
	if ctx == nil || s == nil || s.tx == nil {
		return errErasureOriginalUnavailable
	}
	var exists, exact bool
	if err := s.tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM erasure_journal_issuance_components WHERE receipt_id=? AND (component=? OR kind=?)),
 EXISTS(SELECT 1 FROM erasure_journal_issuance_components WHERE receipt_id=? AND component=? AND kind=? AND byte_count=? AND chunk_count=? AND component_hash=?)`,
		receipt, c.Component, c.Kind, receipt, c.Component, c.Kind, c.ByteCount, c.ChunkCount, c.Hash).Scan(&exists, &exact); err != nil {
		return err
	}
	if exists {
		if !exact {
			return errErasureOriginalUnavailable
		}
		return nil
	}
	_, err := s.tx.ExecContext(ctx, `INSERT INTO erasure_journal_issuance_components(receipt_id,component,kind,byte_count,chunk_count,component_hash) VALUES(?,?,?,?,?,?)`, receipt, c.Component, c.Kind, c.ByteCount, c.ChunkCount, c.Hash)
	return err
}

func (s *erasureOriginalJournalSink) RetainOriginalHeader(ctx context.Context, h erasureOriginalHeader) error {
	if ctx == nil || s == nil || s.tx == nil {
		return errErasureOriginalUnavailable
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(raw) > 16384 {
		return errErasureOriginalUnavailable
	}
	var exists, exact bool
	if err := s.tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM erasure_journal_issuances WHERE receipt_id=?),
 EXISTS(SELECT 1 FROM erasure_journal_issuances WHERE receipt_id=? AND header=? AND component_count=?)`,
		h.ReceiptID, h.ReceiptID, raw, h.ComponentCount).Scan(&exists, &exact); err != nil {
		return err
	}
	if exists {
		if !exact {
			return errErasureOriginalUnavailable
		}
		return nil
	}
	_, err = s.tx.ExecContext(ctx, `INSERT INTO erasure_journal_issuances(receipt_id,header,component_count) VALUES(?,?,?)`, h.ReceiptID, raw, h.ComponentCount)
	return err
}

// This reader proves representation integrity in one pinned journal snapshot.
// It does not authorize restore/ACK: independently retained basis and the typed
// original issuer witness must still be verified by the trusted journal owner.
// Legacy absence is explicit sql.ErrNoRows, never synthesized from live policy.
func readErasureOriginalJournalIssuance(ctx context.Context, tx *sql.Tx, envelope erasureOriginalJournalEnvelope) (erasureOriginalHeader, error) {
	var zero erasureOriginalHeader
	if ctx == nil || tx == nil {
		return zero, errErasureOriginalUnavailable
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return zero, err
	}
	if _, err = decodeErasureOriginalJournalEnvelope(string(rawEnvelope)); err != nil {
		return zero, err
	}
	if envelope.Issuance == nil {
		return zero, sql.ErrNoRows
	}
	id := envelope.Receipt.ReceiptID
	var size, count int64
	if err = tx.QueryRowContext(ctx, `SELECT length(header),component_count FROM erasure_journal_issuances WHERE receipt_id=?`, id).Scan(&size, &count); err != nil {
		return zero, err
	}
	if size < 1 || size > 16384 || (count != 3 && count != 4) {
		return zero, errErasureOriginalUnavailable
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT header FROM erasure_journal_issuances WHERE receipt_id=?`, id).Scan(&raw); err != nil {
		return zero, err
	}
	var h erasureOriginalHeader
	if int64(len(raw)) != size || json.Unmarshal(raw, &h) != nil {
		return zero, errErasureOriginalUnavailable
	}
	canonical, err := json.Marshal(h)
	if err != nil || string(canonical) != string(raw) {
		return zero, errErasureOriginalUnavailable
	}
	a := envelope.Issuance
	if h.ReceiptID != id || h.Version != a.Version || h.BasisSequence != a.BasisSequence || h.BasisHash != a.BasisHash || h.IssuanceHash != a.IssuanceHash || h.ComponentCount != count ||
		h.SourceEpoch < 1 || h.SourceEpoch == math.MaxInt64 || h.SourceEpoch+1 != envelope.Receipt.PolicyEpoch || h.Principal != envelope.Principal || h.CommandFingerprint != envelope.CommandFingerprint || h.ClosureFingerprint != envelope.Receipt.ClosureFingerprint {
		return zero, errErasureOriginalUnavailable
	}
	digest, err := beginErasureIssuanceHash(ctx, h)
	if err != nil {
		return zero, err
	}
	components, err := erasureOriginalJournalComponents(ctx, tx, h)
	if err != nil {
		return zero, err
	}
	for _, c := range components {
		if err = walkErasureOriginalJournalComponent(ctx, tx, h, c, nil); err != nil {
			return zero, err
		}
		if err = digest.appendComponent(ctx, c); err != nil {
			return zero, err
		}
	}
	hash, err := digest.finish(ctx)
	if err != nil {
		return zero, err
	}
	if hash != h.IssuanceHash {
		return zero, errErasureOriginalUnavailable
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return h, nil
}

func erasureOriginalJournalComponents(ctx context.Context, q erasureJournalQuerier, h erasureOriginalHeader) ([]erasureOriginalComponent, error) {
	var result []erasureOriginalComponent
	seen := map[string]bool{}
	for next := int64(1); next <= h.ComponentCount; next++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var bounded bool
		err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_journal_issuance_components WHERE receipt_id=? AND component=?
 AND length(CAST(kind AS BLOB)) BETWEEN 1 AND 32 AND byte_count>0 AND chunk_count>0 AND length(component_hash)=64)`, h.ReceiptID, next).Scan(&bounded)
		if err != nil {
			return nil, err
		}
		if !bounded {
			return nil, errErasureOriginalUnavailable
		}
		c := erasureOriginalComponent{Component: next}
		if err = q.QueryRowContext(ctx, `SELECT kind,byte_count,chunk_count,component_hash FROM erasure_journal_issuance_components WHERE receipt_id=? AND component=?`, h.ReceiptID, next).Scan(&c.Kind, &c.ByteCount, &c.ChunkCount, &c.Hash); err != nil {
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
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_journal_issuance_components WHERE receipt_id=? AND (component<1 OR component>?))`, h.ReceiptID, h.ComponentCount).Scan(&extra); err != nil {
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
func walkErasureOriginalJournalComponent(ctx context.Context, q erasureJournalQuerier, h erasureOriginalHeader, c erasureOriginalComponent, visit func(int64, []byte) error) error {
	var extra bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_journal_issuance_chunks WHERE receipt_id=? AND component=? AND (chunk<1 OR chunk>?))`, h.ReceiptID, c.Component, c.ChunkCount).Scan(&extra); err != nil {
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
		if err := q.QueryRowContext(ctx, `SELECT length(bytes) FROM erasure_journal_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=?`, h.ReceiptID, c.Component, next).Scan(&size); err != nil {
			return err
		}

		if size < 1 || size > 4096 || size > c.ByteCount-total {
			return errErasureOriginalUnavailable
		}
		var raw []byte
		if err := q.QueryRowContext(ctx, `SELECT bytes FROM erasure_journal_issuance_chunks WHERE receipt_id=? AND component=? AND chunk=?`, h.ReceiptID, c.Component, next).Scan(&raw); err != nil {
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

// Structural v2 receipt-chain check only. This does not authorize any receipt:
// the owner must verify each original issuance and independently retained basis
// in the same pinned transaction before restore/ACK. Legacy nil anchors stay pending.
func erasureOriginalJournalReadHead(ctx context.Context, q *sql.Tx, identity string) (erasureJournalHead, error) {
	var h erasureJournalHead
	if ctx == nil || q == nil {
		return h, erasureJournalUnavailable()
	}
	if err := ctx.Err(); err != nil {
		return h, err
	}
	var mode string
	if err := q.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
		return h, erasureJournalUnavailable()
	}
	definitions := make(map[string]bool, len(erasureOriginalJournalV2Definitions()))
	for _, definition := range erasureOriginalJournalV2Definitions() {
		definitions[definition] = false
	}
	rows, err := q.QueryContext(ctx, `SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT ?`, len(definitions)+1)
	if err != nil {
		return h, erasureJournalUnavailable()
	}
	for rows.Next() {
		var definition string
		if rows.Scan(&definition) != nil {
			rows.Close()
			return h, erasureJournalUnavailable()
		}
		seen, ok := definitions[definition]
		if !ok || seen {
			rows.Close()
			return h, erasureJournalUnavailable()
		}
		definitions[definition] = true
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return h, erasureJournalUnavailable()
	}
	for _, seen := range definitions {
		if !seen {
			return h, erasureJournalUnavailable()
		}
	}
	var version int
	if err := q.QueryRowContext(ctx, `SELECT version,core_id,sequence,head_hash FROM erasure_journal_identity WHERE singleton=1`).
		Scan(&version, &h.CoreID, &h.Sequence, &h.Hash); err != nil {
		return h, erasureJournalUnavailable()
	}
	var count, maximum int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MAX(sequence),0) FROM erasure_journal_receipts`).Scan(&count, &maximum); err != nil || version != 2 || h.CoreID != identity || !validSHA256(h.Hash) || h.Sequence < 0 || count != h.Sequence || maximum != h.Sequence {
		return h, erasureJournalUnavailable()
	}
	if h.Sequence == 0 {
		if h.Hash != erasureJournalZero {
			return h, erasureJournalUnavailable()
		}
		if err := ctx.Err(); err != nil {
			return erasureJournalHead{}, err
		}
		return h, nil
	}
	// Validate every predecessor from the fixed zero anchor. Bounded pages keep
	// at most 1 MiB of envelopes in each query; the caller's deadline bounds the
	// complete scan. An unchecked prefix must never authorize a later append.
	var sequence int64
	previous := erasureJournalZero
	for sequence < h.Sequence {
		if ctx.Err() != nil {
			return h, erasureJournalUnavailable()
		}
		rows, err := q.QueryContext(ctx, `SELECT sequence,receipt_id,envelope,previous_hash,entry_hash
 FROM erasure_journal_receipts WHERE sequence>? ORDER BY sequence LIMIT 64`, sequence)
		if err != nil {
			return h, erasureJournalUnavailable()
		}
		start := sequence
		for rows.Next() {
			var next int64
			var receiptID, raw, predecessor, digest string
			if ctx.Err() != nil || rows.Scan(&next, &receiptID, &raw, &predecessor, &digest) != nil {
				rows.Close()
				return h, erasureJournalUnavailable()
			}
			e, err := decodeErasureOriginalJournalEnvelope(raw)
			if err != nil || next != sequence+1 || next > h.Sequence || e.Receipt.CoreID != identity ||
				e.Receipt.Sequence != next || e.Receipt.ReceiptID != receiptID || predecessor != previous ||
				digest != erasureJournalDigest(previous, raw) {
				rows.Close()
				return h, erasureJournalUnavailable()
			}
			sequence, previous = next, digest
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil || sequence == start {
			return h, erasureJournalUnavailable()
		}
	}
	if previous != h.Hash {
		return h, erasureJournalUnavailable()
	}
	return h, nil
}
