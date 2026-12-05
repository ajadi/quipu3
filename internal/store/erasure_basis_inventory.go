package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// Read the raw native inventory, without joins that hide orphaned records.
// The bootstrap/transition publisher keeps this cursor in its admitted state;
// this primitive does not activate enrollment or publish a catalog commit.
// Each call hydrates one bounded identity and no native payload.
func nextErasureBasisNativeKeyUsing(ctx context.Context, tx erasureBasisReader, family, after string) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if tx == nil {
		return "", false, errErasureBasisNativeKey
	}
	registry, err := erasureBasisNativeRegistry(ctx)
	if err != nil {
		return "", false, err
	}
	columns, ok := registry[family]
	if !ok || len(columns) == 0 {
		return "", false, errErasureBasisNativeKey
	}
	key, found, err := nextErasureBasisPhysicalOwnerKey(ctx, tx, family, family, columns, after)
	if err != nil {
		return "", false, err
	}
	physical, mapped := erasureBasisProjectionForOwner(family)
	if !mapped {
		return key, found, nil
	}
	enabled, err := erasureBasisProjectionEnabled(ctx, tx)
	if err == nil && enabled && family == "solo_historical_authority" {
		var version int
		err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
		enabled = version >= 73
	}
	if err != nil || !enabled {
		return key, found, err
	}
	other, otherFound, err := nextErasureBasisPhysicalOwnerKey(ctx, tx, family, physical, columns, after)
	if err != nil {
		return "", false, err
	}
	if !otherFound {
		return key, found, nil
	}
	if !found {
		return other, true, nil
	}
	a, err := decodeErasureBasisNativeKey(ctx, family, key)
	if err != nil {
		return "", false, err
	}
	b, err := decodeErasureBasisNativeKey(ctx, family, other)
	if err != nil {
		return "", false, err
	}
	for i := range a {
		switch av := a[i].(type) {
		case string:
			bv := b[i].(string)
			if av < bv {
				return key, true, nil
			}
			if av > bv {
				return other, true, nil
			}
		case int64:
			bv := b[i].(int64)
			if av < bv {
				return key, true, nil
			}
			if av > bv {
				return other, true, nil
			}
		default:
			return "", false, errErasureBasisNativeKey
		}
	}
	return key, true, nil
}

// Two indexed LIMIT 1 seeks cover both physical inventories. No JOIN can hide
// orphan projection owners and no UNION materializes an unbounded key set.
func nextErasureBasisPhysicalOwnerKey(ctx context.Context, tx erasureBasisReader, family, physical string, columns []erasureBasisKeyColumn, after string) (string, bool, error) {
	var err error
	quote := func(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }
	var names, order, guards, sizes, placeholders, nulls []string
	for _, column := range columns {
		name := quote(column.name)
		names = append(names, name)
		nulls = append(nulls, name+" IS NULL")
		ordered := name
		if column.kind == "TEXT" {
			ordered += " COLLATE BINARY"
			guards = append(guards, "typeof("+name+")='text'")
		} else {
			guards = append(guards, "typeof("+name+")='integer'")
		}
		order = append(order, ordered)
		sizes = append(sizes, "length(CAST("+name+" AS BLOB))")
		placeholders = append(placeholders, "?")
	}
	// Check lengths before hydrating columns: oversized corrupt keys cannot
	// cause their bodies to be copied into Go. Go owns canonical JSON encoding.
	guards = append(guards, "("+strings.Join(sizes, "+")+")<="+strconv.Itoa(erasureBasisNativeKeyBytes))
	var projection []string
	for _, name := range names {
		projection = append(projection, "CASE WHEN "+strings.Join(guards, " AND ")+" THEN "+name+" ELSE NULL END")
	}
	query := "SELECT " + strings.Join(projection, ",") + " FROM " + quote(physical)
	var args []any
	if after != "" {
		args, err = decodeErasureBasisNativeKey(ctx, family, after)
		if err != nil {
			return "", false, err
		}
		// NULL sorts before a valid cursor, but is not a valid native identity.
		// Keep it visible on resumed scans rather than silently exhausting a
		// corrupt inventory through SQL's three-valued tuple comparison.
		query += " WHERE (" + strings.Join(nulls, " OR ") + ") OR (" + strings.Join(order, ",") + ")>(" + strings.Join(placeholders, ",") + ")"
	}
	query += " ORDER BY " + strings.Join(order, ",") + " LIMIT 1"
	parts := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for i := range parts {
		destinations[i] = &parts[i]
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(destinations...)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	key, err := encodeErasureBasisNativeKey(ctx, family, parts)
	if err != nil {
		return "", false, err
	}
	return key, true, nil
}

func nextErasureBasisNativeKey(ctx context.Context, tx *sql.Tx, family, after string) (string, bool, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return nextErasureBasisNativeKeyUsing(ctx, reader, family, after)
}
