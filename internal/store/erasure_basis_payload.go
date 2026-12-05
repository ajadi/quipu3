package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ajadi/quipu3/internal/domain"
)

var errErasureBasisPayload = errors.New("invalid native erasure payload basis")

type erasureBasisPayloadMetadata struct {
	Receipt      string `json:"receipt_id"`
	Kind         string `json:"object_kind"`
	ID           string `json:"object_id"`
	Revision     int64  `json:"object_revision"`
	PayloadBytes int64  `json:"original_payload_bytes"`
	RedactedAt   int64  `json:"redacted_at"`
}

// Capture preserves the global first seal and its current native scrub equation.
// The original byte count is retained producer metadata, not recovered content
// or a reconstruction of the original admitted authority.
func captureErasureBasisPayloadUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if tx == nil || family != "erasure_payload_redactions" {
		return zero, errErasureBasisPayload
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	m := erasureBasisPayloadMetadata{Kind: p[0].(string), ID: p[1].(string), Revision: p[2].(int64)}
	if domain.ValidateID(m.ID) != nil || m.Revision < 1 {
		return zero, errErasureBasisPayload
	}
	var target, equation string
	var targetRevision int64
	var parts []any
	switch m.Kind {
	case "source":
		if m.Revision != 1 {
			return zero, errErasureBasisPayload
		}
		target, targetRevision, parts = "intake_events", 1, []any{m.ID}
		equation = `EXISTS(SELECT 1 FROM intake_events WHERE receipt_id=m.object_id AND payload_state='receipt' AND envelope=m.marker)`
	case "evidence":
		if m.Revision != 1 {
			return zero, errErasureBasisPayload
		}
		target, targetRevision, parts = "evidence_records", 1, []any{m.ID}
		equation = `EXISTS(SELECT 1 FROM evidence_records WHERE evidence_id=m.object_id AND claimed_actor=m.marker)`
	case "assertion":
		target, targetRevision, parts = "assertion_versions", m.Revision, []any{m.ID, m.Revision}
		equation = `EXISTS(SELECT 1 FROM assertion_versions WHERE assertion_id=m.object_id AND version=m.object_revision AND interpretation=m.marker)`
	default:
		return zero, errErasureBasisPayload
	}
	where := ` WHERE object_kind=? AND object_id=? AND object_revision=?`
	err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_kind AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(marker AS BLOB)))),0) FROM erasure_payload_redactions`+where, 256, m.Kind, m.ID, m.Revision)
	if err != nil {
		return zero, err
	}
	err = tx.QueryRowContext(ctx, `SELECT receipt_id,payload_bytes,redacted_at FROM erasure_payload_redactions`+where, m.Kind, m.ID, m.Revision).Scan(&m.Receipt, &m.PayloadBytes, &m.RedactedAt)
	if err != nil {
		return zero, err
	}
	if domain.ValidateID(m.Receipt) != nil || m.PayloadBytes < 0 || m.PayloadBytes > 65536 || m.RedactedAt <= 0 {
		return zero, errErasureBasisPayload
	}
	var valid bool
	// Native body equality is evaluated in SQLite; no payload or marker is hydrated.
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_payload_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision WHERE m.object_kind=? AND m.object_id=? AND m.object_revision=? AND r.recorded_at>0 AND r.recorded_at<=m.redacted_at AND m.marker=json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND `+equation+`)`, m.Kind, m.ID, m.Revision).Scan(&valid)
	if err != nil {
		return zero, err
	}
	if !valid {
		return zero, errErasureBasisPayload
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM erasure_receipts WHERE receipt_id=?`, 0, m.Receipt); err != nil {
		return zero, err
	}
	var receiptSequence int64
	if err = tx.QueryRowContext(ctx, `SELECT sequence FROM erasure_receipts WHERE receipt_id=?`, m.Receipt).Scan(&receiptSequence); err != nil {
		return zero, err
	}
	if receiptSequence < 1 {
		return zero, errErasureBasisPayload
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	for _, edge := range []struct {
		predicate, family string
		revision          int64
		parts             []any
	}{
		{"receipt_id", "erasure_receipts", 0, []any{receiptSequence}},
		{"object", "erasure_objects", 0, []any{m.Receipt, m.Kind, m.ID, m.Revision}},
		{"native_payload", target, targetRevision, parts},
	} {
		r, e := erasureBasisRelation(ctx, edge.predicate, edge.family, edge.revision, edge.parts...)
		if e != nil {
			return zero, e
		}
		f.Relations = append(f.Relations, r)
	}
	f.Metadata, err = json.Marshal(m)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func captureErasureBasisPayload(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisPayloadUsing(ctx, reader, family, nativeKey)
}
