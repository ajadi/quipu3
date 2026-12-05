package store

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

// SQLite storage classes are part of retained evidence. Plain JSON conflates
// BLOB with base64 TEXT and INTEGER with integral REAL. Keep typed scalars in
// durable fingerprints/receipts, separately from the decoded admission view.
func encodeCutoverRow(row cutoverRow) ([]byte, error) {
	if isCutoverEvidenceTable(row.Table) {
		return encodeCutoverEvidenceRow(row)
	}
	return encodeCutoverLeafRow(row)
}

func encodeCutoverLeafRow(row cutoverRow) ([]byte, error) {
	if !utf8.ValidString(row.Table) {
		return nil, cutoverReadError()
	}
	type scalar struct {
		Kind  string `json:"kind"`
		Value any    `json:"value"`
	}
	values := make(map[string]scalar, len(row.Values))
	for name, raw := range row.Values {
		if !utf8.ValidString(name) {
			return nil, cutoverReadError()
		}
		var value scalar
		switch v := raw.(type) {
		case nil:
			value = scalar{Kind: "null"}
		case string:
			if len(v) > domain.MaxContentBytes || !utf8.ValidString(v) {
				return nil, cutoverReadError()
			}
			value = scalar{Kind: "text", Value: v}
		case []byte:
			if len(v) > domain.MaxContentBytes {
				return nil, cutoverReadError()
			}
			value = scalar{Kind: "blob", Value: v}
		case int64:
			value = scalar{Kind: "integer", Value: strconv.FormatInt(v, 10)}
		case float64:
			value = scalar{Kind: "real", Value: fmt.Sprintf("%016x", math.Float64bits(v))}
		default:
			return nil, cutoverReadError()
		}
		values[name] = value
	}
	return json.Marshal(struct {
		Table  string            `json:"table"`
		Values map[string]scalar `json:"values"`
	}{row.Table, values})
}

// Native evidence carries the original leaf bytes once. Encoding a receipt as
// another JSON BLOB would wrap its base64 again on every consolidation.
func encodeCutoverEvidenceRow(row cutoverRow) ([]byte, error) {
	header := cutoverRow{Table: row.Table, Values: make(map[string]any, len(row.Values))}
	var payload []byte
	for name, value := range row.Values {
		if name == "payload" {
			var ok bool
			payload, ok = value.([]byte)
			if !ok || len(payload) == 0 || len(payload) > domain.MaxContentBytes {
				return nil, cutoverReadError()
			}
		} else {
			header.Values[name] = value
		}
	}
	encoded, err := encodeCutoverLeafRow(header)
	if err != nil || len(encoded) > cutoverMaxEvidenceHeader {
		return nil, cutoverReadError()
	}
	result := []byte("quipu-cutover-native:1\n")
	result = binary.BigEndian.AppendUint32(result, uint32(len(encoded)))
	result = append(result, encoded...)
	result = binary.BigEndian.AppendUint32(result, uint32(len(payload)))
	return append(result, payload...), nil
}

func cutoverRowByteLimit(row cutoverRow) int {
	if isCutoverEvidenceTable(row.Table) {
		return cutoverMaxEvidenceHeader + domain.MaxContentBytes + 64
	}
	return domain.MaxContentBytes
}
