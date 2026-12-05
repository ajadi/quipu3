package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
)

const cutoverMaxSchemaObjects = 2048
const cutoverMaxGenerations = 256

type cutoverSchemaObject struct {
	Kind, Table, SQL string
}

type cutoverSchemaReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readCutoverSchema(ctx context.Context, conn cutoverSchemaReader) (map[string]cutoverSchemaObject, error) {
	rows, err := conn.QueryContext(ctx, "SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema LIMIT ?", cutoverMaxSchemaObjects+1)
	if err != nil {
		return nil, cutoverReadError()
	}
	defer rows.Close()
	result := map[string]cutoverSchemaObject{}
	for rows.Next() {
		var name string
		var object cutoverSchemaObject
		if len(result) >= cutoverMaxSchemaObjects || rows.Scan(&object.Kind, &name, &object.Table, &object.SQL) != nil || len(name) > 256 || len(object.Table) > 256 || len(object.SQL) > 65536 {
			return nil, cutoverReadError()
		}
		if _, duplicate := result[name]; duplicate {
			return nil, cutoverReadError()
		}
		result[name] = object
	}
	if rows.Err() != nil {
		return nil, cutoverReadError()
	}
	return result, nil
}

// Only catalogs compiled from immutable embedded migrations are shared. Source
// observations and dynamic vector shapes are never cached. Returned maps are
// private copies, so callers cannot mutate the process-wide expected catalog.
var cutoverExpectedCatalogs sync.Map // map[int]map[string]cutoverSchemaObject

func cutoverExpectedBaseCatalog(ctx context.Context, version int) (map[string]cutoverSchemaObject, error) {
	if version < 1 || version > len(migrations) {
		return nil, cutoverReadError()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cached, ok := cutoverExpectedCatalogs.Load(version)
	if !ok {
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			return nil, cutoverReadError()
		}
		defer db.Close()
		conn, err := db.Conn(ctx)
		if err != nil {
			return nil, cutoverReadError()
		}
		defer conn.Close()
		if _, err = applyMigrationRange(ctx, conn, 0, version, migrations[:version]); err != nil {
			return nil, cutoverReadError()
		}
		catalog, err := readCutoverSchema(ctx, conn)
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		// Concurrent cold callers build under their own deadlines; no caller
		// waits for another caller's migration transaction or failed build.
		cached, _ = cutoverExpectedCatalogs.LoadOrStore(version, catalog)
	}
	original := cached.(map[string]cutoverSchemaObject)
	result := make(map[string]cutoverSchemaObject, len(original))
	for name, object := range original {
		result[name] = object
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// The migration ledger states provenance, not schema authenticity. Build the
// exact expected catalog from this binary's immutable migrations before querying
// any source table. Unknown objects and altered expressions are never evaluated.
func verifyCutoverSchema(ctx context.Context, source *sql.Conn, version int) error {
	return verifyCutoverSchemaMode(ctx, source, version, false)
}

func verifyCutoverSchemaMode(ctx context.Context, source cutoverSchemaReader, version int, strictDerived bool) error {
	if version < 1 || version > len(migrations) {
		return cutoverReadError()
	}
	actual, err := readCutoverSchema(ctx, source)
	if err != nil {
		return err
	}
	expected, err := cutoverExpectedBaseCatalog(ctx, version)
	if err != nil {
		return err
	}
	for name, object := range expected {
		if actual[name] != object {
			return cutoverReadError()
		}
	}
	// Only after the durable table definition is authenticated can we read its
	// bounded generation metadata to recognize disposable vec indexes/shadows.
	// Build only source-specific vec catalogs in a fresh isolated database.
	// The cached base contains no generation metadata or source observations.
	referenceDB, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return cutoverReadError()
	}
	defer referenceDB.Close()
	reference, err := referenceDB.Conn(ctx)
	if err != nil {
		return cutoverReadError()
	}
	defer reference.Close()
	rows, err := source.QueryContext(ctx, "SELECT id,dimensions,vec_index_version FROM embedding_generations LIMIT ?", cutoverMaxGenerations+1)
	if err != nil {
		return cutoverReadError()
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var id int64
		var dimensions, layout int
		count++
		if count > cutoverMaxGenerations || rows.Scan(&id, &dimensions, &layout) != nil || id < 1 || dimensions < 1 || dimensions > 8192 || layout < 0 || layout > 2 {
			return cutoverReadError()
		}
		name := vecTable(id)
		object, exists := actual[name]
		if !exists {
			if strictDerived {
				return cutoverReadError()
			}
			continue // a missing derived index can be rebuilt from durable vectors
		}
		columns := fmt.Sprintf("embedding FLOAT[%d] distance_metric=cosine", dimensions)
		if layout < 2 {
			columns = "scope_key TEXT PARTITION KEY," + columns
		}
		definition := "CREATE VIRTUAL TABLE " + name + " USING vec0(" + columns + ")"
		// Historical vec creators differ only in insignificant ASCII whitespace.
		// Neither accepted grammar has literals, comments or source identifiers.
		if object.Kind != "table" || object.Table != name || compactCutoverSQL(object.SQL) != compactCutoverSQL(definition) {
			return cutoverReadError()
		}
		if _, err = reference.ExecContext(ctx, definition); err != nil {
			return cutoverReadError()
		}
		actual[name] = cutoverSchemaObject{Kind: "table", Table: name, SQL: definition}
	}
	if rows.Err() != nil {
		return cutoverReadError()
	}
	derived, err := readCutoverSchema(ctx, reference)
	if err != nil {
		return err
	}
	for name, object := range derived {
		if base, exists := expected[name]; exists && base != object {
			return cutoverReadError()
		}
		expected[name] = object
	}
	if len(actual) != len(expected) {
		return cutoverReadError()
	}
	for name, object := range expected {
		if actual[name] != object {
			return cutoverReadError()
		}
	}
	return nil
}

func compactCutoverSQL(sql string) string {
	return strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(sql)
}

func verifyCutoverLedger(ctx context.Context, conn cutoverSchemaReader, version int) error {
	if version < 1 || version > len(migrations) {
		return cutoverReadError()
	}
	rows, err := conn.QueryContext(ctx, "SELECT version,checksum FROM schema_migrations ORDER BY version LIMIT ?", version+1)
	if err != nil {
		return cutoverReadError()
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var recorded int
		var checksum string
		if count >= version || rows.Scan(&recorded, &checksum) != nil || recorded != count+1 || checksum != migrations[count].checksum {
			return cutoverReadError()
		}
		count++
	}
	if rows.Err() != nil || count != version {
		return cutoverReadError()
	}
	return nil
}
