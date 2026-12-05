package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const erasureBasisNativeSchema = 64
const erasureBasisNativeKeyBytes = 2048

var errErasureBasisNativeKey = errors.New("invalid erasure basis native identity")

type erasureBasisKeyColumn struct {
	name string
	kind string
}

// This cache contains only declarations compiled into this binary. No source
// schema, caller SQL or caller JSON can add a family or change its key shape.
var erasureBasisNativeRegistries sync.Map

func erasureBasisNativeRegistry(ctx context.Context) (map[string][]erasureBasisKeyColumn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cached, ok := erasureBasisNativeRegistries.Load(erasureBasisNativeSchema); ok {
		return cloneErasureBasisNativeRegistry(cached.(map[string][]erasureBasisKeyColumn)), nil
	}
	catalog, err := cutoverExpectedBaseCatalog(ctx, erasureBasisNativeSchema)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	registry := make(map[string][]erasureBasisKeyColumn)
	for family, object := range catalog {
		if object.Kind != "table" || strings.HasPrefix(family, "sqlite_") || family == "atom_fts" || strings.HasPrefix(family, "atom_fts_") || family == "legacy_atom_fts" || strings.HasPrefix(family, "legacy_atom_fts_") || family == "atom_embeddings" || family == "atom_vec_rows" {
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(object.SQL)), "CREATE TABLE") {
			return nil, errErasureBasisNativeKey
		}
		// Execute only the authenticated, immutable native table declaration in
		// an isolated empty database. SQLite resolves declared PK order/types.
		if _, err = conn.ExecContext(ctx, object.SQL); err != nil {
			return nil, err
		}
		rows, queryErr := conn.QueryContext(ctx, "SELECT name,type,pk FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk LIMIT 65", family)
		if queryErr != nil {
			return nil, queryErr
		}
		var columns []erasureBasisKeyColumn
		for rows.Next() {
			var column erasureBasisKeyColumn
			var ordinal int
			if len(columns) >= 64 || rows.Scan(&column.name, &column.kind, &ordinal) != nil || ordinal != len(columns)+1 || (column.kind != "TEXT" && column.kind != "INTEGER") {
				rows.Close()
				return nil, errErasureBasisNativeKey
			}
			columns = append(columns, column)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		// A table without a declared PK is recognized but has no safe codec.
		// Do not invent a rowid identity or silently treat it as enrolled.
		registry[family] = columns
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	cached, _ := erasureBasisNativeRegistries.LoadOrStore(erasureBasisNativeSchema, registry)
	return cloneErasureBasisNativeRegistry(cached.(map[string][]erasureBasisKeyColumn)), nil
}

func cloneErasureBasisNativeRegistry(original map[string][]erasureBasisKeyColumn) map[string][]erasureBasisKeyColumn {
	copy := make(map[string][]erasureBasisKeyColumn, len(original))
	for family, columns := range original {
		copy[family] = append([]erasureBasisKeyColumn(nil), columns...)
	}
	return copy
}

// encodeErasureBasisNativeKey is a structural identity codec, not a native
// row/producer validator or activation gate. Family adapters must additionally
// prove column constraints, native associations, revision and provenance.
func encodeErasureBasisNativeKey(ctx context.Context, family string, parts []any) (string, error) {
	registry, err := erasureBasisNativeRegistry(ctx)
	if err != nil {
		return "", err
	}
	columns, exists := registry[family]
	if !exists || len(columns) == 0 || len(parts) != len(columns) {
		return "", errErasureBasisNativeKey
	}
	inputBytes := 2 + len(parts) - 1
	for i, column := range columns {
		switch column.kind {
		case "TEXT":
			value, ok := parts[i].(string)
			if !ok || len(value) > erasureBasisNativeKeyBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				return "", errErasureBasisNativeKey
			}
			inputBytes += len(value) + 2
		case "INTEGER":
			value, ok := parts[i].(int64)
			if !ok {
				return "", errErasureBasisNativeKey
			}
			inputBytes += len(strconv.FormatInt(value, 10))
		}
		if inputBytes > erasureBasisNativeKeyBytes {
			return "", errErasureBasisNativeKey
		}
	}
	raw, err := json.Marshal(parts)
	if err != nil || len(raw) > erasureBasisNativeKeyBytes {
		return "", errErasureBasisNativeKey
	}
	return string(raw), nil
}

func decodeErasureBasisNativeKey(ctx context.Context, family, key string) ([]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Bound encoded bytes before JSON parsing. UseNumber avoids floating-point
	// truncation of int64 identities; re-encoding rejects all alternate syntax.
	if len(key) == 0 || len(key) > erasureBasisNativeKeyBytes || !utf8.ValidString(key) {
		return nil, errErasureBasisNativeKey
	}
	decoder := json.NewDecoder(strings.NewReader(key))
	decoder.UseNumber()
	var parts []any
	if decoder.Decode(&parts) != nil || len(parts) > 64 {
		return nil, errErasureBasisNativeKey
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errErasureBasisNativeKey
	}
	for i, part := range parts {
		if number, ok := part.(json.Number); ok {
			value, err := number.Int64()
			if err != nil {
				return nil, errErasureBasisNativeKey
			}
			parts[i] = value
		}
	}
	canonical, err := encodeErasureBasisNativeKey(ctx, family, parts)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal([]byte(canonical), []byte(key)) {
		return nil, errErasureBasisNativeKey
	}
	return parts, nil
}

func erasureBasisNativeFamilies(ctx context.Context) ([]string, error) {
	registry, err := erasureBasisNativeRegistry(ctx)
	if err != nil {
		return nil, err
	}
	families := make([]string, 0, len(registry))
	for family := range registry {
		families = append(families, family)
	}
	sort.Strings(families)
	return families, nil
}
