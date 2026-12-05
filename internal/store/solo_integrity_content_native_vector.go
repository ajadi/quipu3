package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/ajadi/quipu3/internal/domain"
)

// Only the fresh, physically empty sqlite-vec layout is supported. Managed
// embeddings do not populate this legacy index. Canonical legacy authority is
// unavailable, so populated chunks (including deleted/free slots) fail closed.
type soloIntegrityContentNativeVector struct {
	Core, Schema, CanonicalVectors, Digest string
	Epoch, Generations, Objects            int64
}

type soloIntegrityNativeVectorCursor struct {
	guard                                       *soloIntegrityAtomSourceCursor
	vectors                                     *soloIntegrityVectorCursor
	parent                                      soloIntegrityContentVector
	cap                                         *soloSanitationCapability
	db                                          *sql.DB
	conn                                        *sql.Conn
	reference                                   *sql.Tx
	last, generations, objects, expectedObjects int64
	done, closed                                bool
}

func (s *Store) beginSoloIntegrityContentNativeVector(ctx context.Context, vectors *soloIntegrityVectorCursor) (c *soloIntegrityNativeVectorCursor, err error) {
	if s == nil || vectors == nil || vectors.guard == nil || vectors.guard.store != s || vectors.guard.lease == nil || vectors.guard.lease.sanitationCutoff == nil {
		return nil, domain.Fail("not_available", "native vectors require a matching sanitation source")
	}
	g := *vectors.guard
	cap := g.lease.sanitationCutoff.cap
	if cap == nil || cap.store != s || !cap.matches(g.owner) || cap.owner.kind != "local" || cap.owner.id == "" {
		return nil, g.reject(soloIntegrityWorkError(ctx, sanitationUnavailable()))
	}
	work := ctx
	parent, err := vectors.Finalize(work)
	if err != nil {
		return nil, err
	}
	g.digest = sha256.New()
	c = &soloIntegrityNativeVectorCursor{guard: &g, vectors: vectors, parent: parent, cap: cap}
	owned := c
	defer func() {
		if err != nil {
			_ = owned.Close()
			err = g.reject(soloIntegrityWorkError(ctx, err))
			c = nil
		}
	}()
	if err = c.fence(work); err != nil {
		return nil, err
	}
	var oversized bool
	// Migration 003's canonical mapping table and its exact two indexes share
	// the native prefix. Their authority belongs to the canonical vector proof;
	// every other matching object remains in this exhaustive native inventory.
	err = g.lease.tx.QueryRowContext(work, `SELECT count(*),coalesce(max(length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+coalesce(length(CAST(sql AS BLOB)),0)),0)>4096 FROM sqlite_schema WHERE (name GLOB 'atom_vec_*' OR name GLOB 'sqlite_autoindex_atom_vec_*') AND name NOT IN ('atom_vec_rows','atom_vec_rows_atom','sqlite_autoindex_atom_vec_rows_1')`).Scan(&c.expectedObjects, &oversized)
	if err != nil {
		return nil, err
	}
	if oversized || c.expectedObjects > 7*4096 {
		return nil, domain.Fail("backpressure", "native vector schema exceeds bounded inventory")
	}
	var readonly int
	if err = g.lease.tx.QueryRowContext(work, `PRAGMA query_only`).Scan(&readonly); err != nil {
		return nil, err
	}
	if readonly != 1 {
		return nil, sanitationUnavailable()
	}
	if err = g.encode([]any{"solo-content-native-vector/empty-v1", parent, c.expectedObjects}); err != nil {
		return nil, err
	}
	c.db, err = sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	c.db.SetMaxOpenConns(1)
	caller := soloIntegrityCallerContext(work)
	c.conn, err = c.db.Conn(caller)
	if err != nil {
		return nil, err
	}
	_, err = c.conn.ExecContext(caller, `PRAGMA page_size=4096; PRAGMA max_page_count=2048; PRAGMA cache_size=-1024; PRAGMA temp_store=MEMORY`)
	if err != nil {
		return nil, err
	}
	// The scratch reference outlives each unit transaction; Close ends it.
	c.reference, err = c.conn.BeginTx(context.WithoutCancel(caller), nil)
	return c, err
}

func (c *soloIntegrityNativeVectorCursor) Close() error {
	if c == nil {
		return nil
	}
	c.closed = true
	if c.reference != nil {
		_ = c.reference.Rollback()
		c.reference = nil
	}
	var err error
	if c.conn != nil {
		err = c.conn.Close()
		c.conn = nil
	}
	if c.db != nil {
		if e := c.db.Close(); err == nil {
			err = e
		}
		c.db = nil
	}
	return err
}

func (c *soloIntegrityNativeVectorCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityNativeVectorCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.closed || c.guard == nil || c.vectors == nil || !soloIntegrityCatalogSameSource(c.guard, c.vectors.guard) || c.guard.lease == nil || c.guard.lease.sanitationCutoff == nil || c.guard.lease.sanitationCutoff.cap != c.cap || c.cap == nil || !c.cap.matches(c.guard.owner) {
		return sanitationUnavailable()
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	p, err := c.vectors.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if p != c.parent {
		return domain.Fail("conflict", "native vector canonical parent changed")
	}
	return nil

}

// One generation per Step: seven bounded schema objects, four version records,
// and scalar empty checks only. No native vector BLOB is hydrated or interpreted.
func (c *soloIntegrityNativeVectorCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, sanitationUnavailable()
	}
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
			if !soloIntegrityLapsed(err) {
				_ = c.Close()
			}
		}
	}()
	work := ctx
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.done {
		return true, nil
	}
	var id int64
	var dimensions, version int
	err = c.guard.lease.tx.QueryRowContext(work, `SELECT id,dimensions,vec_index_version FROM embedding_generations WHERE id>? ORDER BY id LIMIT 1`, c.last).Scan(&id, &dimensions, &version)
	if err == sql.ErrNoRows {
		err = nil
		if c.generations != c.parent.Generations || c.objects != c.expectedObjects {
			return false, domain.Fail("not_available", "native vector schema has detached objects")
		}
		c.done = true
		return true, c.fence(work)
	}
	if err != nil {
		return false, err
	}
	if id <= 0 || dimensions < 1 || dimensions > 8192 || version != vecIndexVersion || c.generations >= 4096 {
		return false, domain.Fail("not_available", "native vector layout version is unsupported")
	}
	caller := soloIntegrityCallerContext(work)
	if op := c.guard.lease.operation; op != nil && op.hooks != nil && op.hooks.beforeNativeScratch != nil {
		if err = op.hooks.beforeNativeScratch(caller); err != nil {
			return false, err
		}
	}
	// A unit's rollback uses its SAVEPOINT. Interrupting scratch DML with
	// the internal deadline could instead roll back the entire transaction.
	if err = createVectorTable(caller, c.reference, id, dimensions); err != nil {
		return false, soloIntegrityScratchError(err)
	}
	name := vecTable(id)
	names := []string{name, name + "_info", name + "_chunks", name + "_rowids", name + "_vector_chunks00", "sqlite_autoindex_" + name + "_info_1", "sqlite_autoindex_" + name + "_vector_chunks00_1"}
	for _, object := range names {
		var actualType, actualTable, expectedType, expectedTable string
		var actualSQL, expectedSQL sql.NullString
		var root int64
		if err = c.reference.QueryRowContext(caller, `SELECT type,tbl_name,sql FROM sqlite_schema WHERE name=?`, object).Scan(&expectedType, &expectedTable, &expectedSQL); err != nil {
			return false, soloIntegrityScratchError(err)
		}
		if err = c.guard.lease.tx.QueryRowContext(work, `SELECT type,tbl_name,sql,rootpage FROM sqlite_schema WHERE name=?`, object).Scan(&actualType, &actualTable, &actualSQL, &root); err != nil {
			return false, err
		}
		if actualType != expectedType || actualTable != expectedTable || actualSQL != expectedSQL || (object == name && root != 0) || (object != name && root <= 0) {
			return false, domain.Fail("not_available", "native vector schema differs from canonical producer")
		}
		if err = c.guard.encode([]any{object, actualType, actualTable, actualSQL}); err != nil {
			return false, err
		}
	}
	// sqlite-vec v0.1.6 uses four fixed creation-version records. Metadata bounds
	// precede even these reads; forged arbitrary values cannot consume memory.
	var count, bytes int64
	query := fmt.Sprintf(`SELECT count(*),coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0) FROM "%s_info"`, name)
	if err = c.guard.lease.tx.QueryRowContext(work, query).Scan(&count, &bytes); err != nil {
		return false, err
	}
	if count != 4 || bytes > 1024 {
		return false, domain.Fail("not_available", "native vector creation metadata is unsupported")
	}
	query = fmt.Sprintf(`SELECT key,typeof(value),CAST(value AS TEXT) FROM "%s_info" ORDER BY key`, name)
	actual, err := c.guard.lease.tx.QueryContext(work, query)
	if err != nil {
		return false, err
	}
	expected, err := c.reference.QueryContext(caller, query)
	if err != nil {
		_ = actual.Close()
		return false, err
	}
	if op := c.guard.lease.operation; op != nil && op.hooks != nil && op.hooks.nativeRows != nil {
		if err = op.hooks.nativeRows(work); err != nil {
			_ = actual.Close()
			_ = expected.Close()
			return false, err
		}
	}
	for i := 0; i < 4; i++ {
		var ak, at, av, ek, et, ev string
		if !actual.Next() {
			err = soloIntegrityWorkError(work, actual.Err())
			if err == nil {
				err = domain.Fail("not_available", "native vector creation metadata is incomplete")
			}
			break
		}
		if !expected.Next() {
			err = soloIntegrityScratchError(expected.Err())
			if err == nil {
				err = domain.Fail("not_available", "native vector creation metadata is incomplete")
			}
			break
		}
		if err = actual.Scan(&ak, &at, &av); err != nil {
			break
		}
		if err = expected.Scan(&ek, &et, &ev); err != nil {
			err = soloIntegrityScratchError(err)
			break
		}
		if ak != ek || at != et || av != ev {
			err = domain.Fail("not_available", "native vector creation metadata differs")
			break
		}
		if err = c.guard.encode([]any{ak, at, av}); err != nil {
			break
		}
	}
	if err == nil {
		err = actual.Err()
	}
	if err == nil {
		err = soloIntegrityScratchError(expected.Err())
	}
	_ = actual.Close()
	_ = expected.Close()
	if err != nil {
		return false, err
	}
	for _, suffix := range []string{"chunks", "rowids", "vector_chunks00"} {
		if err = c.guard.lease.tx.QueryRowContext(work, fmt.Sprintf(`SELECT count(*) FROM "%s_%s"`, name, suffix)).Scan(&count); err != nil {
			return false, err
		}
		if count != 0 {
			return false, domain.Fail("not_available", "populated or residual native vector pages lack canonical legacy authority")
		}
	}
	if err = c.guard.lease.tx.QueryRowContext(work, `SELECT count(*) FROM sqlite_sequence WHERE name IN (?,?)`, name+"_chunks", name+"_rowids").Scan(&count); err != nil {
		return false, err
	}
	if count != 0 {
		return false, domain.Fail("not_available", "native vector allocation history is unsupported")
	}
	if _, err = c.reference.ExecContext(caller, "DROP TABLE "+name); err != nil {
		return false, err
	}
	c.last = id
	c.generations++
	c.objects += int64(len(names))
	return false, c.fence(work)
}

func (c *soloIntegrityNativeVectorCursor) Finalize(ctx context.Context) (r soloIntegrityContentNativeVector, err error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityNativeVectorCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (r soloIntegrityContentNativeVector, err error) {
	if c == nil || c.guard == nil {
		return r, sanitationUnavailable()
	}
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
			if !soloIntegrityLapsed(err) {
				_ = c.Close()
			}
			r = soloIntegrityContentNativeVector{}
		}
	}()
	work := ctx
	if err = c.fenceWith(work, w); err != nil {
		return r, err
	}
	if !c.done {
		return r, domain.Fail("not_available", "native vector physical inventory is incomplete")
	}
	g := c.guard
	return soloIntegrityContentNativeVector{Core: g.core, Schema: g.schema.Digest, CanonicalVectors: c.parent.Digest, Digest: hex.EncodeToString(g.digest.Sum(nil)), Epoch: g.owner.epoch, Generations: c.generations, Objects: c.objects}, nil
}
