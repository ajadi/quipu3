package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

func soloIntegrityScanSQLite(ctx context.Context, conn *sql.Conn, result *SoloIntegrityWorkerResult) error {
	for _, pragma := range []string{"PRAGMA integrity_check", "PRAGMA foreign_key_check"} {
		rows, err := conn.QueryContext(ctx, pragma)
		if err != nil {
			return err
		}
		for rows.Next() {
			if len(result.Findings) == 64 {
				rows.Close()
				return soloIntegrityScanFailure()
			}
			if pragma == "PRAGMA integrity_check" {
				var message string
				if err = rows.Scan(&message); err != nil {
					rows.Close()
					return err
				}
				if message != "ok" {
					result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "sqlite_integrity"})
				}
			} else {
				var table, parent string
				var row sql.NullInt64
				var key int64
				if err = rows.Scan(&table, &row, &parent, &key); err != nil {
					rows.Close()
					return err
				}
				result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "foreign_key", Row: row.Int64})
			}
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err = rows.Close(); err != nil {
			return err
		}
	}
	if err := verifyLedger(ctx, conn, migrations); err != nil {
		return err
	}
	valid, err := soloIntegritySchema(ctx, conn)
	if err != nil {
		return err
	}
	if !valid {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "schema"})
		result.Pending = append(result.Pending, "atom_event_revisions")
		return nil
	}
	result.Completed = []string{"sqlite", "foreign_keys", "identity_schema_migrations"}
	result.Next = &SoloIntegrityScanCursor{Phase: "atoms"}
	return nil
}

// Keep catalog buffers bounded by comparing one object at a time. Native
// reference allocations share the process budget; its cache plus the artifact
// cache total the specified 8 MiB. Only registry-proved vec definitions are added.
func soloIntegritySchema(ctx context.Context, source *sql.Conn) (valid bool, err error) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return false, err
	}
	defer func() {
		if e := db.Close(); err == nil {
			err = e
		}
	}()
	db.SetMaxOpenConns(1)
	reference, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		if e := reference.Close(); err == nil {
			err = e
		}
	}()
	if _, err = reference.ExecContext(ctx, "PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY"); err != nil {
		return false, err
	}
	if _, err = applyMigrationRange(ctx, reference, 0, SchemaVersion, migrations); err != nil {
		return false, err
	}
	base, err := soloIntegrityCatalog(ctx, source, reference, false)
	if err != nil || !base {
		return false, err
	}
	rows, err := source.QueryContext(ctx, "SELECT id,dimensions,vec_index_version FROM embedding_generations ORDER BY id LIMIT 257")
	if err != nil {
		return false, err
	}
	count := 0
	for rows.Next() {
		var id int64
		var dimensions, layout int
		if err = rows.Scan(&id, &dimensions, &layout); err != nil {
			rows.Close()
			return false, err
		}
		count++
		if count > 256 || id <= 0 || dimensions < 1 || dimensions > 8192 || layout < 0 || layout > 2 {
			rows.Close()
			return false, nil
		}
		name := vecTable(id)
		var present bool
		if err = source.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name=?)", name).Scan(&present); err != nil {
			rows.Close()
			return false, err
		}
		if !present {
			continue
		}
		columns := fmt.Sprintf("embedding FLOAT[%d] distance_metric=cosine", dimensions)
		if layout < 2 {
			columns = "scope_key TEXT PARTITION KEY," + columns
		}
		if _, err = reference.ExecContext(ctx, "CREATE VIRTUAL TABLE "+name+" USING vec0("+columns+")"); err != nil {
			rows.Close()
			return false, err
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	if err = rows.Close(); err != nil {
		return false, err
	}
	return soloIntegrityCatalog(ctx, source, reference, true)
}

func soloIntegrityCatalog(ctx context.Context, source, reference *sql.Conn, exact bool) (valid bool, err error) {
	rows, err := reference.QueryContext(ctx, "SELECT type,name,tbl_name,length(CAST(coalesce(sql,'') AS BLOB)) FROM sqlite_schema ORDER BY name")
	if err != nil {
		return false, err
	}
	defer func() {
		if e := rows.Close(); err == nil {
			err = e
		}
	}()
	count := 0
	for rows.Next() {
		var kind, name, table string
		var size int
		if err = rows.Scan(&kind, &name, &table, &size); err != nil {
			return false, err
		}
		count++
		if count > 2048 || len(name) > 256 || len(table) > 256 || size > 131072 {
			return false, soloIntegrityScanFailure()
		}
		var sourceKind, sourceTable string
		var sourceSize int
		err = source.QueryRowContext(ctx, "SELECT type,tbl_name,length(CAST(coalesce(sql,'') AS BLOB)) FROM sqlite_schema WHERE name=?", name).Scan(&sourceKind, &sourceTable, &sourceSize)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if sourceKind != kind || sourceTable != table || sourceSize > 131072 {
			return false, nil
		}
		var expected, actual string
		if err = reference.QueryRowContext(ctx, "SELECT coalesce(sql,'') FROM sqlite_schema WHERE name=?", name).Scan(&expected); err != nil {
			return false, err
		}
		if err = source.QueryRowContext(ctx, "SELECT coalesce(sql,'') FROM sqlite_schema WHERE name=?", name).Scan(&actual); err != nil {
			return false, err
		}
		if expected != actual && !(len(name) >= 9 && name[:9] == "atom_vec_" && compactCutoverSQL(expected) == compactCutoverSQL(actual)) {
			return false, nil
		}
	}
	if err = rows.Err(); err != nil {
		return false, err
	}
	if err = rows.Close(); err != nil {
		return false, err
	}
	if exact {
		var actualCount int
		if err = source.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&actualCount); err != nil {
			return false, err
		}
		if actualCount != count {
			return false, nil
		}
	}
	return true, nil
}

func soloIntegrityScanAtoms(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT a.rowid,a.revision,count(e.id),coalesce(min(e.atom_revision),0),coalesce(max(e.atom_revision),0)
	 FROM atoms a LEFT JOIN events e ON e.atom_id=a.id WHERE a.rowid>? GROUP BY a.rowid ORDER BY a.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row, head, count, first, latest int64
		if err = rows.Scan(&row, &head, &count, &first, &latest); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if head < 1 || count != head || first != 1 || latest != head {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "atom_revision_chain", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM atoms WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "atoms", After: last}
	} else {
		result.Completed = []string{"atom_revision_chain"}
		result.Next = &SoloIntegrityScanCursor{Phase: "events"}
	}
	return nil
}

func soloIntegrityScanEvents(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT e.rowid,
	 EXISTS(SELECT 1 FROM erasure_atom_redactions r WHERE r.copy_kind='atom_event' AND r.copy_id=e.id AND r.copy_revision=e.atom_revision AND e.payload=r.marker),
	 CASE WHEN json_valid(e.payload) THEN
	 json_extract(e.payload,'$.id') IS e.atom_id AND json_extract(e.payload,'$.revision') IS e.atom_revision
	 AND (json_extract(e.payload,'$.scope.mode')='project' AND 'project:'||json_extract(e.payload,'$.scope.project_id') IS e.scope_key OR e.scope_key='global' AND json_extract(e.payload,'$.scope.mode')='global')
	 ELSE 0 END,
	 CASE WHEN e.atom_revision=a.revision AND json_valid(e.payload)
	 AND NOT EXISTS(SELECT 1 FROM erasure_atom_redactions r WHERE r.copy_kind='atom' AND r.copy_id=a.id AND r.copy_revision=a.revision AND a.content=r.marker) THEN
	 json_extract(e.payload,'$.content') IS a.content AND json_extract(e.payload,'$.status') IS a.status
	 AND json_extract(e.payload,'$.kind') IS a.kind AND json_extract(e.payload,'$.memory_class') IS a.memory_class
	 AND coalesce(json_extract(e.payload,'$.session_id'),'') IS a.session_id
	 AND json_extract(e.payload,'$.confidence') IS a.confidence AND json_extract(e.payload,'$.importance') IS a.importance
	 AND json_extract(e.payload,'$.access_count') IS a.access_count
	 AND json_extract(e.payload,'$.provenance') IS json(a.provenance)
	 AND (json_extract(e.payload,'$.value') IS (SELECT json(profile) FROM atom_value_profiles WHERE atom_id=a.id)
	 OR json_type(e.payload,'$.value') IS NULL AND (SELECT json(profile) FROM atom_value_profiles WHERE atom_id=a.id)='{"version":1,"revision":1,"importance_origin":"legacy_unknown","authority":"legacy_unknown"}')
	 AND (json_type(e.payload,'$.tags') IN ('array','null'))
	 AND coalesce(json_array_length(e.payload,'$.tags'),0)=(SELECT count(*) FROM atom_tags WHERE atom_id=a.id)
	 AND NOT EXISTS(SELECT 1 FROM json_each(e.payload,'$.tags') j WHERE j.type!='text' OR NOT EXISTS(SELECT 1 FROM atom_tags t WHERE t.atom_id=a.id AND t.tag=j.value))
	 AND NOT EXISTS(SELECT 1 FROM json_each(e.payload,'$.tags') j GROUP BY j.value HAVING count(*)>1)
	 ELSE 1 END,
	 CASE WHEN e.atom_revision=a.revision AND json_valid(e.payload)
	 AND NOT EXISTS(SELECT 1 FROM erasure_atom_redactions r WHERE r.copy_kind='atom' AND r.copy_id=a.id AND r.copy_revision=a.revision AND a.content=r.marker) THEN
	 CASE WHEN length(coalesce(json_extract(e.payload,'$.created_at'),''))<=64 AND length(coalesce(json_extract(e.payload,'$.updated_at'),''))<=64
	 AND length(coalesce(json_extract(e.payload,'$.valid_from'),''))<=64 AND length(coalesce(json_extract(e.payload,'$.valid_until'),''))<=64
	 AND length(coalesce(json_extract(e.payload,'$.last_accessed'),''))<=64 THEN
	 json_object('created',json_extract(e.payload,'$.created_at'),'updated',json_extract(e.payload,'$.updated_at'),
	 'valid_from',json_extract(e.payload,'$.valid_from'),'valid_until',json_extract(e.payload,'$.valid_until'),'accessed',json_extract(e.payload,'$.last_accessed'),
	 'stored',json_array(a.created_at,a.updated_at,a.valid_from,a.valid_until,a.last_accessed)) ELSE '' END ELSE NULL END
	 FROM events e JOIN atoms a ON a.id=e.atom_id WHERE e.rowid>? ORDER BY e.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var redacted, identity, head bool
		var times sql.NullString
		if err = rows.Scan(&row, &redacted, &identity, &head, &times); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if redacted {
			continue
		}
		if !identity || !head || times.Valid && !soloIntegrityEventTimes(times.String) {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "event_identity_head", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM events WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "events", After: last}
	} else {
		result.Completed = []string{"event_identity_head"}
		result.Next = &SoloIntegrityScanCursor{Phase: "embeddings"}
	}
	return nil
}

// Only bounded timestamp metadata crosses the SQLite boundary, never the atom
// body. Canonical writers persist microseconds while event JSON retains the
// original nanoseconds, so comparison uses that same durable precision.
func soloIntegrityEventTimes(value string) bool {
	if len(value) > 1024 {
		return false
	}
	var v struct {
		Created    *string  `json:"created"`
		Updated    *string  `json:"updated"`
		ValidFrom  *string  `json:"valid_from"`
		ValidUntil *string  `json:"valid_until"`
		Accessed   *string  `json:"accessed"`
		Stored     []*int64 `json:"stored"`
	}
	if json.Unmarshal([]byte(value), &v) != nil || len(v.Stored) != 5 || v.Created == nil || v.Updated == nil {
		return false
	}
	for i, text := range []*string{v.Created, v.Updated, v.ValidFrom, v.ValidUntil, v.Accessed} {
		if text == nil || v.Stored[i] == nil {
			if text != nil || v.Stored[i] != nil {
				return false
			}
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, *text)
		if err != nil || parsed.UnixMicro() != *v.Stored[i] {
			return false
		}
	}
	return true
}

// A legacy vector must keep its index mapping. A protected (scope-policy-v1)
// vector is canonical without one: the authorized vector path never writes a
// mapping or a native index row for it (authorized_vectors.go), so a missing
// mapping is not damage there. A mapping that exists must still be valid.
func soloIntegrityScanEmbeddings(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT e.rowid,e.vector,g.dimensions,m.vec_rowid,
	 EXISTS(SELECT 1 FROM atoms a WHERE a.id=e.atom_id AND a.authorization_model='scope-policy-v1')
	 FROM atom_embeddings e JOIN embedding_generations g ON g.id=e.generation_id
	 LEFT JOIN atom_vec_rows m ON m.generation_id=e.generation_id AND m.atom_id=e.atom_id
	 WHERE e.rowid>? ORDER BY e.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var vector []byte
		var dimensions int
		var mapped sql.NullInt64
		var protected bool
		if err = rows.Scan(&row, &vector, &dimensions, &mapped, &protected); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		valid := dimensions > 0 && dimensions <= 8192 && len(vector) == 4*dimensions && (mapped.Valid && mapped.Int64 > 0 || protected && !mapped.Valid)
		if valid {
			for offset := 0; offset < len(vector); offset += 4 {
				x := float64(math.Float32frombits(binary.LittleEndian.Uint32(vector[offset : offset+4])))
				if math.IsNaN(x) || math.IsInf(x, 0) {
					valid = false
					break
				}
			}
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "vector_bytes_mapping", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM atom_embeddings WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "embeddings", After: last}
	} else {
		result.Completed = []string{"vector_bytes_mapping"}
		result.Next = &SoloIntegrityScanCursor{Phase: "vector_index"}
	}
	return nil
}

// Physical vec rows are checked in both directions. Only the generation registry
// supplies table names. Redacted vectors require the separate retained erasure
// proof phase; their original bytes are never compared with replacement zeroes.
func soloIntegrityScanVectorIndex(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) error {
	var generation int64
	var layout int
	query := "SELECT id,vec_index_version FROM embedding_generations WHERE id>=? ORDER BY id LIMIT 1"
	if cursor.Generation == 0 {
		query = "SELECT id,vec_index_version FROM embedding_generations ORDER BY id LIMIT 1"
	}
	var err error
	if cursor.Generation == 0 {
		err = conn.QueryRowContext(ctx, query).Scan(&generation, &layout)
	} else {
		err = conn.QueryRowContext(ctx, query, cursor.Generation).Scan(&generation, &layout)
	}
	if err == sql.ErrNoRows {
		result.Completed = []string{"vector_index"}
		result.Next = &SoloIntegrityScanCursor{Phase: "fts"}
		return nil
	}
	if err != nil {
		return err
	}
	if generation <= 0 || layout < 0 || layout > 2 {
		return soloIntegrityScanFailure()
	}
	table := vecTable(generation)
	var present bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&present); err != nil {
		return err
	}
	if !present {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "vector_generation_index", Row: generation})
		result.Next = &SoloIntegrityScanCursor{Phase: "vector_index", Generation: generation + 1}
		return nil
	}
	// A unified keyset catches missing and extra rows without loading an index.
	key, join := "m.vec_rowid", "m.vec_rowid=k.id"
	if layout == 0 {
		key, join = "a.rowid", "m.atom_id=(SELECT id FROM atoms WHERE rowid=k.id)"
	}
	partition := "1"
	if layout < 2 {
		partition = "v.scope_key IS a.scope_key"
	}
	statement := `WITH keys AS (SELECT ` + key + ` id FROM atom_vec_rows m
	 JOIN atom_embeddings e ON e.atom_id=m.atom_id AND e.generation_id=m.generation_id
	 JOIN atoms a ON a.id=m.atom_id WHERE m.generation_id=? AND a.authorization_model='legacy'
	 UNION SELECT rowid FROM ` + table + `)
	 SELECT k.id, v.embedding IS NOT NULL,
	 e.vector IS NOT NULL AND a.authorization_model='legacy',
	 CASE WHEN v.embedding IS NOT NULL AND e.vector IS NOT NULL THEN v.embedding IS e.vector AND ` + partition + ` ELSE 0 END,
	 EXISTS(SELECT 1 FROM erasure_atom_redactions r WHERE r.copy_kind='atom_embedding' AND r.copy_id=m.atom_id AND r.copy_revision=m.generation_id)
	 FROM keys k LEFT JOIN ` + table + ` v ON v.rowid=k.id
	 LEFT JOIN atom_vec_rows m ON ` + join + ` AND m.generation_id=?
	 LEFT JOIN atom_embeddings e ON e.atom_id=m.atom_id AND e.generation_id=m.generation_id
	 LEFT JOIN atoms a ON a.id=m.atom_id WHERE k.id>? ORDER BY k.id LIMIT 64`
	rows, err := conn.QueryContext(ctx, statement, generation, generation, cursor.After)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := cursor.After
	for rows.Next() {
		var row int64
		var indexed, canonical, equal, redacted bool
		if err = rows.Scan(&row, &indexed, &canonical, &equal, &redacted); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if redacted {
			result.Pending = append(result.Pending, "redacted_vector_index")
			continue
		}
		if !indexed || !canonical || !equal {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "vector_index_contents", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid>?) OR EXISTS(SELECT 1 FROM atom_vec_rows m JOIN atom_embeddings e ON e.atom_id=m.atom_id AND e.generation_id=m.generation_id JOIN atoms a ON a.id=m.atom_id WHERE m.generation_id=? AND `+key+`>? AND a.authorization_model='legacy')`, last, generation, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "vector_index", Generation: generation, After: last}
	} else {
		result.Next = &SoloIntegrityScanCursor{Phase: "vector_index", Generation: generation + 1}
	}
	return nil
}

// Fixed TEMP vocab tables read the stored token instances rather than the
// external-content SELECT facade. The immutable artifact cannot be written;
// query_only is disabled solely while creating these trusted temporary readers.
func soloIntegrityScanFTS(ctx context.Context, source *sql.Conn, after int64, result *SoloIntegrityWorkerResult) (err error) {
	if _, err = source.ExecContext(ctx, `PRAGMA query_only=OFF;
	 CREATE VIRTUAL TABLE temp.integrity_atom_vocab USING fts5vocab(main,atom_fts,instance);
	 CREATE VIRTUAL TABLE temp.integrity_legacy_vocab USING fts5vocab(main,legacy_atom_fts,instance);
	 PRAGMA query_only=ON`); err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer func() {
		if e := db.Close(); err == nil {
			err = e
		}
	}()
	db.SetMaxOpenConns(1)
	reference, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if e := reference.Close(); err == nil {
			err = e
		}
	}()
	if _, err = reference.ExecContext(ctx, `PRAGMA cache_size=-4096; PRAGMA temp_store=MEMORY;
	 CREATE VIRTUAL TABLE expected USING fts5(content_folded);
	 CREATE VIRTUAL TABLE expected_vocab USING fts5vocab(expected,instance)`); err != nil {
		return err
	}
	if after == 0 {
		var invalid bool
		if err = source.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atom_fts_docsize WHERE id<=0) OR EXISTS(SELECT 1 FROM legacy_atom_fts_docsize WHERE id<=0) OR EXISTS(SELECT 1 FROM temp.integrity_atom_vocab WHERE doc<=0) OR EXISTS(SELECT 1 FROM temp.integrity_legacy_vocab WHERE doc<=0)`).Scan(&invalid); err != nil {
			return err
		}
		if invalid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "fts_row_identity"})
		}
	}
	rows, err := source.QueryContext(ctx, `WITH keys AS (
	 SELECT rowid id FROM atoms UNION SELECT id FROM atom_fts_docsize UNION SELECT id FROM legacy_atom_fts_docsize
	 UNION SELECT doc FROM temp.integrity_atom_vocab UNION SELECT doc FROM temp.integrity_legacy_vocab)
	 SELECT k.id,a.content_folded,a.authorization_model,
	 EXISTS(SELECT 1 FROM erasure_atom_redactions r WHERE r.copy_kind='atom' AND r.copy_id=a.id AND r.copy_revision=a.revision AND a.content=r.marker)
	 FROM keys k LEFT JOIN atoms a ON a.rowid=k.id WHERE k.id>? ORDER BY k.id LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var content, model sql.NullString
		var redacted bool
		if err = rows.Scan(&row, &content, &model, &redacted); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		for _, index := range []struct {
			table, vocab string
			eligible     bool
		}{
			{"atom_fts", "integrity_atom_vocab", content.Valid && !redacted},
			{"legacy_atom_fts", "integrity_legacy_vocab", content.Valid && model.String == "legacy" && !redacted},
		} {
			if _, err = reference.ExecContext(ctx, "DELETE FROM expected"); err != nil {
				return err
			}
			if index.eligible {
				if _, err = reference.ExecContext(ctx, "INSERT INTO expected(rowid,content_folded) VALUES(?,?)", row, content.String); err != nil {
					return err
				}
			}
			var expectedSize, actualSize []byte
			e := reference.QueryRowContext(ctx, "SELECT sz FROM expected_docsize WHERE id=?", row).Scan(&expectedSize)
			if e != nil && e != sql.ErrNoRows {
				return e
			}
			a := source.QueryRowContext(ctx, "SELECT sz FROM "+index.table+"_docsize WHERE id=?", row).Scan(&actualSize)
			if a != nil && a != sql.ErrNoRows {
				return a
			}
			valid := (e == nil) == (a == nil) && string(expectedSize) == string(actualSize)
			tokens, tokenErr := soloIntegrityFTSTokens(ctx, source, reference, index.vocab, row)
			if tokenErr != nil {
				return tokenErr
			}
			if !valid || !tokens {
				result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "fts_contents", Row: row})
				break
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = source.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM atoms WHERE rowid>?) OR EXISTS(SELECT 1 FROM atom_fts_docsize WHERE id>?) OR EXISTS(SELECT 1 FROM legacy_atom_fts_docsize WHERE id>?) OR EXISTS(SELECT 1 FROM temp.integrity_atom_vocab WHERE doc>?) OR EXISTS(SELECT 1 FROM temp.integrity_legacy_vocab WHERE doc>?)`, last, last, last, last, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "fts", After: last}
	} else {
		result.Completed = []string{"fts_external_content"}
		result.Next = &SoloIntegrityScanCursor{Phase: "intake"}
	}
	return nil
}

// Receipt payloads are not original envelopes. They are deferred to the typed
// retention proof rather than fingerprinting a privacy replacement as evidence.
func soloIntegrityScanIntake(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT rowid,source_namespace,event_id,event_type,fingerprint,envelope,occurred_at,observed_at,coalesce(correlation_id,''),coalesce(causation_id,''),payload_state FROM intake_events WHERE rowid>? ORDER BY rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row, occurred, observed int64
		var source, id, kind, fingerprint, envelope, correlation, causation, state string
		if err = rows.Scan(&row, &source, &id, &kind, &fingerprint, &envelope, &occurred, &observed, &correlation, &causation, &state); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if state == "receipt" {
			result.Pending = soloIntegrityUnion(result.Pending, []string{"retained_intake_receipts"})
			continue
		}
		parsed, parseErr := intake.Parse([]byte(envelope))
		if state != "original" || !ValidIntakeNamespace(source) || parseErr != nil || !bytes.Equal(parsed.Canonical, []byte(envelope)) || parsed.Fingerprint != fingerprint || parsed.Envelope.EventID != id || parsed.Envelope.EventType != kind || parsed.OccurredAt.UnixMicro() != occurred || observed <= 0 || parsed.Envelope.CorrelationID != correlation || parsed.Envelope.CausationID != causation {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "intake_original_fingerprint", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM intake_events WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "intake", After: last}
	} else {
		result.Completed = []string{"intake_original_fingerprint"}
		result.Next = &SoloIntegrityScanCursor{Phase: "assertions"}
	}
	return nil
}

// Each bounded row proves one complete, at-most-1024-version source chain.
// SQL aggregates retain no envelope or interpretation bodies in application memory.
func soloIntegrityScanAssertions(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT a.rowid,a.source_namespace,
 (SELECT count(*) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=a.current_version
 AND (SELECT min(version) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=1
 AND (SELECT max(version) FROM assertion_versions v WHERE v.assertion_id=a.assertion_id)=a.current_version
 AND NOT EXISTS(SELECT 1 FROM assertion_versions v
 LEFT JOIN evidence_records e ON e.evidence_id=v.evidence_id
 LEFT JOIN intake_events i ON i.receipt_id=v.evidence_id
 LEFT JOIN evidence_records founding ON founding.evidence_id=a.assertion_id
 WHERE v.assertion_id=a.assertion_id AND (
 e.evidence_id IS NULL OR i.receipt_id IS NULL OR e.evidence_version<>1
 OR e.trusted_source<>a.source_namespace OR i.source_namespace<>a.source_namespace
 OR e.memberships<>i.scopes OR e.memberships<>founding.memberships
 OR e.occurred_at<>i.occurred_at OR e.observed_at<>i.observed_at
 OR (v.version=1 AND (v.evidence_id<>a.assertion_id OR v.parent_version IS NOT NULL))
 OR (v.version>1 AND (v.parent_version IS NULL OR v.parent_version<>v.version-1))
 OR v.opposing_roots<>'[]' OR json_array_length(v.supporting_roots)<>1
 OR json_extract(v.supporting_roots,'$[0].evidence_id') IS NOT v.evidence_id
 OR json_extract(v.supporting_roots,'$[0].version') IS NOT 1))
 FROM assertions a WHERE a.rowid>? ORDER BY a.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var source string
		var valid bool
		if err = rows.Scan(&row, &source, &valid); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if !valid || !ValidIntakeNamespace(source) {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "assertion_source_chain", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM assertions WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "assertions", After: last}
	} else {
		result.Completed = []string{"assertion_source_chains"}
		result.Next = &SoloIntegrityScanCursor{Phase: "knowledge"}
	}
	return nil
}

// One page checks exact retained versions, not merely current Knowledge heads.
// Native query errors escape unchanged; malformed persisted values are findings.
// These physical tables are the complete Knowledge lineage/withdrawal namespace.
// Views carry no independent records and are not evaluated by the empty proof.
var soloIntegrityKnowledgeEmptyTables = [...]string{
	"knowledge_commands", "knowledge_current_dependencies", "knowledge_dependency_barriers",
	"knowledge_heads", "knowledge_invalidation_commands", "knowledge_invalidation_participants",
	"knowledge_invalidation_projection", "knowledge_lineage_barriers", "knowledge_lineage_frontier",
	"knowledge_lineage_sweep_commands", "knowledge_lineage_sweep_participants", "knowledge_parent_bindings",
	"knowledge_parent_edges", "knowledge_rebuild_plans", "knowledge_rebuild_reference_sets",
	"knowledge_rebuild_references", "knowledge_records", "knowledge_selections",
	"knowledge_source_identities", "knowledge_sources", "knowledge_versions",
}

func soloIntegrityScanKnowledge(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT v.rowid,v.knowledge_id,v.revision,v.body,v.body_hash,c.request,c.fingerprint,r.memberships,r.memberships_hash,r.source_count,v.sources_hash,
 h.revision=(SELECT max(revision) FROM knowledge_versions WHERE knowledge_id=v.knowledge_id)
 AND h.revision=(SELECT count(*) FROM knowledge_versions WHERE knowledge_id=v.knowledge_id)
 AND v.parent_revision=v.revision-1 AND v.recorded_at>=r.recorded_at
 AND c.knowledge_id=v.knowledge_id AND c.revision=v.revision AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at
 AND (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=v.knowledge_id)=r.source_count
 AND (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=v.knowledge_id AND revision=v.revision)=r.source_count
 AND NOT EXISTS(SELECT 1 FROM knowledge_sources s LEFT JOIN assertion_versions a ON a.assertion_id=s.assertion_id AND a.version=s.assertion_version LEFT JOIN knowledge_source_identities f ON f.knowledge_id=s.knowledge_id AND f.assertion_id=s.assertion_id WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND (a.evidence_id IS NOT s.evidence_id OR f.founding_evidence_id IS NOT s.assertion_id))
 FROM knowledge_versions v LEFT JOIN knowledge_records r ON r.knowledge_id=v.knowledge_id LEFT JOIN knowledge_heads h ON h.knowledge_id=v.knowledge_id LEFT JOIN knowledge_commands c ON c.principal=v.principal AND c.command_id=v.command_id WHERE v.rowid>? ORDER BY v.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var id, body, bodyHash, request, fingerprint, members, membersHash, sourceHash string
		var revision, count int
		var valid sql.NullBool
		if err = rows.Scan(&row, &id, &revision, &body, &bodyHash, &request, &fingerprint, &members, &membersHash, &count, &sourceHash, &valid); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		var parsed domain.KnowledgeBody
		_, scopesErr := knowledgeScopes(members)
		ok := valid.Valid && valid.Bool && domain.ValidateID(id) == nil && scopesErr == nil && knowledgeHash([]byte(members)) == membersHash && count >= 1 && count <= domain.MaxKnowledgeSources
		var redacted, commandRedacted bool
		if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_copy_redactions WHERE copy_kind='knowledge' AND copy_id=? AND copy_revision=?),EXISTS(SELECT 1 FROM erasure_copy_redactions WHERE copy_kind='knowledge_command' AND copy_id=? AND copy_revision=?)`, id, revision, id, revision).Scan(&redacted, &commandRedacted); err != nil {
			return err
		}
		if commandRedacted {
			result.Pending = append(result.Pending, "retained_knowledge_command_receipts")
		} else {
			ok = ok && knowledgeHash([]byte(request)) == fingerprint
		}
		if redacted {
			result.Pending = append(result.Pending, "retained_knowledge_receipts")
		} else {
			ok = ok && knowledgeHash([]byte(body)) == bodyHash && json.Unmarshal([]byte(body), &parsed) == nil && len(parsed.Sources) == count
		}
		sources, e := conn.QueryContext(ctx, `SELECT s.assertion_id,s.assertion_version,s.role,s.evidence_id,e.memberships FROM knowledge_sources s JOIN evidence_records e ON e.evidence_id=s.evidence_id WHERE s.knowledge_id=? AND s.revision=? ORDER BY s.assertion_id LIMIT 17`, id, revision)
		if e != nil {
			return e
		}
		m := knowledgeMetadata{}
		for sources.Next() {
			info := knowledgeSource{}
			if e = sources.Scan(&info.ref.AssertionID, &info.ref.Version, &info.ref.Role, &info.evidence, &info.scopes); e != nil {
				sources.Close()
				return e
			}
			m.sources = append(m.sources, info)
		}
		if e = sources.Err(); e != nil {
			sources.Close()
			return e
		}
		if e = sources.Close(); e != nil {
			return e
		}
		ok = ok && len(m.sources) == count && knowledgeSourceHash(m) == sourceHash
		if !redacted && len(parsed.Sources) == len(m.sources) {
			for i, info := range m.sources {
				ok = ok && parsed.Sources[i] == info.ref
			}
		}
		parents, lineageOK, e := soloIntegrityKnowledgeLineage(ctx, conn, id, revision)
		if e != nil {
			return e
		}
		ok = ok && lineageOK
		if !redacted {
			ok = ok && slices.Equal(parsed.Parents, parents)
		}
		if !ok {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "knowledge_version_binding", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM knowledge_versions WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "knowledge", After: last}
	} else {
		result.Completed = []string{"knowledge_version_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "knowledge_inventory"}
		if len(result.Findings) == 0 {
			empty := true
			for _, table := range soloIntegrityKnowledgeEmptyTables {
				var occupied bool
				if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+")").Scan(&occupied); err != nil {
					return err
				}
				if occupied {
					empty = false
					break
				}
			}
			if empty {
				result.Completed = append(result.Completed, "knowledge_lineage_withdrawal_empty")
			}
		}
	}
	return nil
}

// Traverse exact retained parent revisions, never mutable heads. The same DAG
// bounds as canonical publication cap both allocations and diamond traversal.
func soloIntegrityKnowledgeLineage(ctx context.Context, conn *sql.Conn, id string, revision int) ([]domain.KnowledgeParent, bool, error) {
	cache := map[string][]domain.KnowledgeParent{}
	depths := map[string]int{}
	path := map[string]bool{}
	edges := 0
	valid := true
	var visit func(string, int, int) ([]domain.KnowledgeParent, error)
	visit = func(current string, version, depth int) ([]domain.KnowledgeParent, error) {
		if depth > domain.MaxKnowledgeGraphDepth || path[current] {
			valid = false
			return nil, nil
		}
		key := fmt.Sprintf("%s/%d", current, version)
		parents, found := cache[key]
		if !found {
			if len(cache) >= domain.MaxKnowledgeGraphNodes {
				valid = false
				return nil, nil
			}
			var count int
			var hash string
			err := conn.QueryRowContext(ctx, `SELECT parent_count,parents_hash FROM knowledge_parent_bindings WHERE knowledge_id=? AND revision=?`, current, version).Scan(&count, &hash)
			if err == sql.ErrNoRows {
				valid = false
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			rows, err := conn.QueryContext(ctx, `SELECT parent_id,parent_revision,role FROM knowledge_parent_edges WHERE knowledge_id=? AND revision=? ORDER BY parent_id LIMIT 17`, current, version)
			if err != nil {
				return nil, err
			}
			parents = []domain.KnowledgeParent{}
			for rows.Next() {
				var p domain.KnowledgeParent
				if err = rows.Scan(&p.KnowledgeID, &p.Revision, &p.Role); err != nil {
					rows.Close()
					return nil, err
				}
				valid = valid && domain.ValidateID(p.KnowledgeID) == nil && p.Revision >= 1 && p.Revision <= domain.MaxKnowledgeRevisions && slices.Contains([]string{"substantive", "reference_only", "unknown"}, p.Role)
				parents = append(parents, p)
			}
			err = rows.Err()
			closeErr := rows.Close()
			if err != nil {
				return nil, err
			}
			if closeErr != nil {
				return nil, closeErr
			}
			valid = valid && count >= 0 && count <= domain.MaxKnowledgeParents && len(parents) == count && knowledgeParentsHash(parents) == hash
			cache[key] = parents
		}
		if previous, found := depths[key]; found && previous >= depth {
			return parents, nil
		}
		depths[key] = depth
		path[current] = true
		defer delete(path, current)
		for _, p := range parents {
			edges++
			if edges > domain.MaxKnowledgeGraphEdges {
				valid = false
				return parents, nil
			}
			var matches bool
			if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_versions WHERE knowledge_id=? AND revision=?) AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=? AND p.revision=? AND NOT EXISTS(SELECT 1 FROM knowledge_sources c WHERE c.knowledge_id=? AND c.revision=? AND c.assertion_id=p.assertion_id AND c.assertion_version=p.assertion_version AND c.evidence_id=p.evidence_id))`, p.KnowledgeID, p.Revision, p.KnowledgeID, p.Revision, current, version).Scan(&matches); err != nil {
				return nil, err
			}
			valid = valid && matches
			if _, err := visit(p.KnowledgeID, p.Revision, depth+1); err != nil {
				return nil, err
			}
		}
		return parents, nil
	}
	parents, err := visit(id, revision, 1)
	return parents, valid, err
}

// Queue identities remain meaningful when the original body has been replaced
// by a typed receipt. This pass never mistakes a pending lease for completion.
func soloIntegrityScanOutbox(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT o.rowid,
 o.sequence=i.rowid AND o.attempts>=0 AND o.consumer IN('memory_policy','state')
 AND (o.leased_until IS NULL OR o.leased_until>0)
 AND (o.delivered_at IS NULL OR o.delivered_at>0)
 AND (b.receipt_id IS NULL OR (b.source_namespace=i.source_namespace AND b.fingerprint=i.fingerprint AND b.memberships=i.scopes AND b.policy_epoch>0 AND b.configuration_revision>0 AND b.admitted_at>0))
 AND (a.receipt_id IS NULL OR (a.fingerprint=i.fingerprint AND a.policy_epoch>0 AND a.admitted_at>0))
 AND (e.receipt_id IS NULL OR (e.sequence=o.sequence AND e.fingerprint=i.fingerprint AND (a.receipt_id IS NULL OR e.project_scope=a.project_scope)))
 FROM intake_outbox o LEFT JOIN intake_events i ON i.receipt_id=o.receipt_id
 LEFT JOIN memory_ingest_bindings b ON b.receipt_id=o.receipt_id
 LEFT JOIN state_authority a ON a.receipt_id=o.receipt_id
 LEFT JOIN state_effects e ON e.receipt_id=o.receipt_id
 WHERE o.rowid>? ORDER BY o.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := after
	for rows.Next() {
		var row int64
		var valid sql.NullBool
		if err = rows.Scan(&row, &valid); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		if !valid.Valid || !valid.Bool {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "outbox_binding", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM intake_outbox WHERE rowid>?)", last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "outbox", After: last}
	} else {
		result.Completed = []string{"outbox_metadata_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "state_checkpoints"}
	}
	return nil
}

// A checkpoint is a bounded, indivisible manifest (256 entities, 64 KiB).
// Process one manifest per page so its complete hash never depends on caller
// supplied rolling state. Replay grammar and typed erasure proofs remain separate.
func soloIntegrityScanStateCheckpoints(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	var horizon, recorded int64
	var count, contentBytes int
	var hash string
	err := conn.QueryRowContext(ctx, `SELECT horizon_sequence,view_count,content_bytes,bindings_hash,recorded_at FROM state_retention_checkpoints WHERE horizon_sequence>? ORDER BY horizon_sequence LIMIT 1`, after).Scan(&horizon, &count, &contentBytes, &hash, &recorded)
	if err == sql.ErrNoRows {
		result.Completed = []string{"state_checkpoint_hashes"}
		result.Next = &SoloIntegrityScanCursor{Phase: "state_tail"}
		return nil
	}
	if err != nil {
		return err
	}
	valid := horizon > 0 && count >= 0 && count <= 256 && contentBytes >= 0 && contentBytes <= domain.MaxContentBytes && recorded > 0
	rows, err := conn.QueryContext(ctx, `SELECT project_scope,kind,entity_id,revision,source_sequence,payload_hash,payload FROM state_retention_views WHERE horizon_sequence=? ORDER BY project_scope,kind,entity_id LIMIT 257`, horizon)
	if err != nil {
		return err
	}
	bindings := make([]stateRetentionBinding, 0, 256)
	total := 0
	for rows.Next() {
		var b stateRetentionBinding
		var body string
		if err = rows.Scan(&b.Project, &b.Kind, &b.Entity, &b.Revision, &b.Sequence, &b.Hash, &body); err != nil {
			rows.Close()
			return err
		}
		b.Bytes = len(body)
		total += b.Bytes
		if len(bindings) == 256 || total > domain.MaxContentBytes {
			rows.Close()
			return soloIntegrityScanFailure()
		}
		var view StateView
		bodyValid := json.Unmarshal([]byte(body), &view) == nil
		canonical, marshalErr := json.Marshal(view)
		if marshalErr != nil {
			rows.Close()
			return marshalErr
		}
		valid = valid && bodyValid && bytes.Equal(canonical, []byte(body)) && knowledgeHash([]byte(body)) == b.Hash && b.Bytes > 0 && b.Revision > 0 && b.Sequence > 0 && b.Sequence <= horizon && stateKind(b.Kind) && view.ProjectScope == b.Project && view.Kind == b.Kind && view.EntityID == b.Entity && view.Revision == b.Revision && view.SourceSequence == b.Sequence && view.ObservedAt.UnixMicro() > 0 && (view.Availability == "current" || view.Availability == "absent")
		var bound bool
		err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_effects x JOIN intake_events i ON i.rowid=x.sequence JOIN state_authority a ON a.receipt_id=i.receipt_id WHERE x.sequence=? AND x.project_scope=? AND x.kind=? AND x.entity_id=? AND x.revision=? AND x.outcome='accepted' AND x.fingerprint=i.fingerprint AND a.fingerprint=i.fingerprint AND a.project_scope=x.project_scope AND a.policy_epoch>0 AND length(a.principal)>0 AND i.observed_at=?) AND ?=(SELECT max(sequence) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<=?)`, b.Sequence, b.Project, b.Kind, b.Entity, b.Revision, view.ObservedAt.UnixMicro(), b.Sequence, b.Project, b.Kind, b.Entity, horizon).Scan(&bound)
		if err != nil {
			rows.Close()
			return err
		}
		valid = valid && bound
		bindings = append(bindings, b)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	manifest, err := json.Marshal(bindings)
	if err != nil {
		return err
	}
	var entities int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT project_scope,kind,entity_id FROM state_effects WHERE outcome='accepted' AND sequence<=? GROUP BY project_scope,kind,entity_id)`, horizon).Scan(&entities); err != nil {
		return err
	}
	valid = valid && len(bindings) == count && entities == count && total == contentBytes && knowledgeHash(manifest) == hash
	result.CheckedRows = 1
	if !valid {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "state_checkpoint_binding", Row: horizon})
	}
	result.Next = &SoloIntegrityScanCursor{Phase: "state_checkpoints", After: horizon}
	return nil
}

// Replay is bounded by the same retained-tail and entity ceilings as canonical
// State reconstruction. It carries no caller-supplied rolling projection.
func soloIntegrityScanStateTail(ctx context.Context, conn *sql.Conn, result *SoloIntegrityWorkerResult) error {
	var cursor, horizon int64
	if err := conn.QueryRowContext(ctx, `SELECT sequence,horizon_sequence FROM state_checkpoint WHERE singleton=1`).Scan(&cursor, &horizon); err != nil {
		return err
	}
	if horizon < 0 || cursor < horizon || cursor-horizon > stateRetentionEvents {
		return soloIntegrityScanFailure()
	}
	// Unsupported typed replay is reported before loading any retained body.
	// It cannot be treated as an ordinary state transition or a clean verdict.
	var compensation, redacted bool
	if err := conn.QueryRowContext(ctx, `SELECT
	 EXISTS(SELECT 1 FROM intake_events WHERE rowid<=? AND event_type='state.compensation/1'),
	 EXISTS(SELECT 1 FROM intake_events i WHERE i.rowid<=? AND i.event_type IN ('state.change/1','state.compensation/1') AND (i.payload_state!='original' OR
	 EXISTS(SELECT 1 FROM erasure_objects e WHERE e.object_kind IN ('state_effect','evidence','source') AND e.object_id=i.receipt_id) OR
	 EXISTS(SELECT 1 FROM erasure_source_roots r WHERE r.source_receipt_id=i.receipt_id) OR
	 EXISTS(SELECT 1 FROM erasure_restore_roots r WHERE r.target_kind='source_root' AND r.target_id=i.receipt_id))) OR
	 EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind IN ('state_projection','state_view'))`, cursor, cursor).Scan(&compensation, &redacted); err != nil {
		return err
	}
	if compensation || redacted {
		if compensation {
			result.Pending = append(result.Pending, "state_tail_compensation_receipts")
		}
		if redacted {
			result.Pending = append(result.Pending, "state_tail_erasure_receipts")
		}
		result.Next = &SoloIntegrityScanCursor{Phase: "state_erasure_copies"}
		return nil
	}
	views := map[stateKey]StateView{}
	// Keep the replay image below half the worker's application-buffer ceiling;
	// the other half remains available for the current envelope and SQL row.
	viewBytes := 0
	viewSize := func(v StateView) int {
		return 256 + len(v.Availability) + len(v.ProjectScope) + len(v.Kind) + len(v.EntityID) + len(v.Status) + len(v.Detail)
	}
	retain := func(key stateKey, view StateView) error {
		next := viewBytes + viewSize(view)
		old, exists := views[key]
		if exists {
			next -= viewSize(old)
		}
		if next > 1<<20 || (len(views) >= stateRetentionEntities && !exists) {
			return soloIntegrityScanFailure()
		}
		views[key], viewBytes = view, next
		return nil
	}
	valid, supported := true, true
	if horizon > 0 {
		var manifest SoloIntegrityWorkerResult
		if err := soloIntegrityScanStateCheckpoints(ctx, conn, horizon-1, &manifest); err != nil {
			return err
		}
		valid = manifest.CheckedRows == 1 && manifest.Next != nil && manifest.Next.After == horizon && len(manifest.Findings) == 0
		rows, err := conn.QueryContext(ctx, `SELECT v.project_scope,v.kind,v.entity_id,v.payload,i.event_type FROM state_retention_views v JOIN intake_events i ON i.rowid=v.source_sequence WHERE v.horizon_sequence=? ORDER BY v.project_scope,v.kind,v.entity_id LIMIT 257`, horizon)
		if err != nil {
			return err
		}
		for rows.Next() {
			var key stateKey
			var body, eventType string
			if err = rows.Scan(&key.project, &key.kind, &key.id, &body, &eventType); err != nil {
				rows.Close()
				return err
			}
			if len(views) >= stateRetentionEntities {
				rows.Close()
				return soloIntegrityScanFailure()
			}
			var view StateView
			if json.Unmarshal([]byte(body), &view) != nil {
				valid = false
			}
			if eventType == "state.compensation/1" {
				supported = false
				result.Pending = append(result.Pending, "state_tail_compensation_receipts")
			} else {
				change := intake.StateChange{Kind: view.Kind, EntityID: view.EntityID, Revision: view.Revision, Status: view.Status, Detail: view.Detail}
				payload, e := json.Marshal(change)
				_, parseErr := intake.StatePayload(intake.Parsed{Envelope: intake.Envelope{EventType: "state.change/1", Payload: payload}})
				valid = valid && e == nil && parseErr == nil && view.Availability == "current" && eventType == "state.change/1"
				// A self-consistent manifest cannot replace the accepted source
				// image. Receipt-only sources were excluded by the metadata gate.
				var envelope, fingerprint string
				var observed, envelopeBytes int64
				if err = conn.QueryRowContext(ctx, `SELECT fingerprint,observed_at,length(CAST(envelope AS BLOB)) FROM intake_events WHERE rowid=?`, view.SourceSequence).Scan(&fingerprint, &observed, &envelopeBytes); err != nil {
					rows.Close()
					return err
				}
				if envelopeBytes < 1 || envelopeBytes > domain.MaxContentBytes {
					rows.Close()
					return soloIntegrityScanFailure()
				}
				if err = conn.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=?`, view.SourceSequence).Scan(&envelope); err != nil {
					rows.Close()
					return err
				}
				source, sourceErr := intake.Parse([]byte(envelope))
				sourceChange, changeErr := intake.StatePayload(source)
				valid = valid && sourceErr == nil && changeErr == nil && source.Fingerprint == fingerprint && source.ProjectScope() == key.project && sourceChange == change && observed == view.ObservedAt.UnixMicro()
			}
			if err = retain(key, view); err != nil {
				rows.Close()
				return err
			}
		}
		err = rows.Err()
		if e := rows.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
	}
	rows, err := conn.QueryContext(ctx, `SELECT i.rowid,i.receipt_id,i.event_type,i.fingerprint,i.observed_at,i.payload_state,o.delivered_at,x.outcome,x.project_scope,x.kind,x.entity_id,x.revision,x.fingerprint FROM intake_events i JOIN intake_outbox o ON o.receipt_id=i.receipt_id AND o.consumer='state' LEFT JOIN state_effects x ON x.sequence=i.rowid WHERE i.rowid>? AND i.rowid<=? ORDER BY i.rowid`, horizon, cursor)
	if err != nil {
		return err
	}
	expected := horizon + 1
	for rows.Next() {
		var seq, observed int64
		var receipt, eventType, fingerprint, payloadState string
		var delivered, revision sql.NullInt64
		var outcome, project, kind, id, effectFingerprint sql.NullString
		if err = rows.Scan(&seq, &receipt, &eventType, &fingerprint, &observed, &payloadState, &delivered, &outcome, &project, &kind, &id, &revision, &effectFingerprint); err != nil {
			rows.Close()
			return err
		}
		result.CheckedRows++
		valid = valid && seq == expected && delivered.Valid && delivered.Int64 > 0
		expected++
		if eventType != "state.change/1" && eventType != "state.compensation/1" {
			valid = valid && !outcome.Valid
			continue
		}
		valid = valid && outcome.Valid && project.Valid && kind.Valid && id.Valid && revision.Valid && effectFingerprint.Valid && effectFingerprint.String == fingerprint
		if eventType == "state.compensation/1" || payloadState != "original" {
			supported = false
			code := "state_tail_compensation_receipts"
			if payloadState != "original" {
				code = "state_tail_erasure_receipts"
			}
			if !slices.Contains(result.Pending, code) {
				result.Pending = append(result.Pending, code)
			}
			continue
		}
		var body string
		if err = conn.QueryRowContext(ctx, `SELECT envelope FROM intake_events WHERE rowid=?`, seq).Scan(&body); err != nil {
			rows.Close()
			return err
		}
		parsed, parseErr := intake.Parse([]byte(body))
		change, changeErr := intake.StatePayload(parsed)
		if parseErr != nil || changeErr != nil || parsed.Fingerprint != fingerprint || parsed.ProjectScope() != project.String || change.Kind != kind.String || change.EntityID != id.String || change.Revision != revision.Int64 {
			valid = false
			continue
		}
		var authority bool
		if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=? AND fingerprint=? AND project_scope=? AND policy_epoch>0 AND length(principal)>0)`, receipt, fingerprint, project.String).Scan(&authority); err != nil {
			rows.Close()
			return err
		}
		valid = valid && authority
		key := stateKey{project.String, kind.String, id.String}
		if outcome.String == "accepted" {
			valid = valid && (!supported || stateOutcome(change, views[key]) == "accepted")
			if err = retain(key, StateView{Availability: "current", ProjectScope: key.project, Kind: key.kind, EntityID: key.id, Revision: change.Revision, Status: change.Status, Detail: change.Detail, SourceSequence: seq, ObservedAt: time.UnixMicro(observed).UTC()}); err != nil {
				rows.Close()
				return err
			}
		} else {
			// Unauthorized is a retained historical authority decision, not a
			// grammar decision that today's grant can reconstruct.
			valid = valid && (outcome.String == "unauthorized" || slices.Contains([]string{"stale", "conflict", "out_of_order"}, outcome.String) && stateOutcome(change, views[key]) == outcome.String)
		}
	}
	err = rows.Err()
	if e := rows.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	valid = valid && expected == cursor+1
	if supported {
		rows, err = conn.QueryContext(ctx, `SELECT project_scope,kind,entity_id,revision,status,detail,source_sequence,updated_at FROM state_projection ORDER BY project_scope,kind,entity_id LIMIT 257`)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var view StateView
			var observed int64
			if err = rows.Scan(&view.ProjectScope, &view.Kind, &view.EntityID, &view.Revision, &view.Status, &view.Detail, &view.SourceSequence, &observed); err != nil {
				rows.Close()
				return err
			}
			count++
			if count > stateRetentionEntities {
				rows.Close()
				return soloIntegrityScanFailure()
			}
			view.ObservedAt = time.UnixMicro(observed).UTC()
			view.Availability = "current"
			valid = valid && view == views[stateKey{view.ProjectScope, view.Kind, view.EntityID}]
		}
		err = rows.Err()
		if e := rows.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		valid = valid && count == len(views)
	}
	if !valid {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "state_replay_tail_binding", Row: cursor})
	} else if supported {
		result.Completed = []string{"state_ordinary_replay_tail"}
	}
	result.Next = &SoloIntegrityScanCursor{Phase: "state_erasure_copies"}
	return nil
}

// A queued revision may legitimately lag the current atom while a builder is
// refreshed. Validate its retained original version, not today's head. The
// initial active generation can also legitimately have no reindex work at all.
func soloIntegrityScanReindex(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT i.rowid,i.source_revision,i.completed_at,g.status,
	 EXISTS(SELECT 1 FROM events e WHERE e.atom_id=i.atom_id AND e.atom_revision=i.source_revision),
	 EXISTS(SELECT 1 FROM atom_embeddings b WHERE b.generation_id=i.generation_id AND b.atom_id=i.atom_id)
	 FROM embedding_reindex_items i LEFT JOIN embedding_generations g ON g.id=i.generation_id
	 WHERE i.rowid>? ORDER BY i.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	last := after
	for rows.Next() {
		var row, revision int64
		var completed sql.NullInt64
		var status sql.NullString
		var version, embedding bool
		if err = rows.Scan(&row, &revision, &completed, &status, &version, &embedding); err != nil {
			rows.Close()
			return err
		}
		last = row
		result.CheckedRows++
		valid := revision > 0 && version && status.Valid && slices.Contains([]string{"active", "building", "retired"}, status.String)
		if completed.Valid {
			valid = valid && completed.Int64 > 0 && embedding
		}
		if status.String != "building" {
			valid = valid && completed.Valid
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "reindex_work_binding", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM embedding_reindex_items WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "reindex", After: last}
	} else {
		result.Completed = []string{"reindex_work_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "rebuild"}
	}
	return nil
}

// A durable plan survives queue cleanup. Its immutable source manifest and
// proposal receipt therefore bind to retained exact versions, not a live job.
func soloIntegrityScanRebuild(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT rowid FROM knowledge_rebuild_plans WHERE rowid>? ORDER BY rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	ids := make([]int64, 0, 64)
	for rows.Next() {
		var row int64
		if err = rows.Scan(&row); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, row)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	last := after
	for _, row := range ids {
		last = row
		result.CheckedRows++
		valid, redacted, e := soloIntegrityPendingRebuildPlan(ctx, conn, row)
		if e != nil {
			return e
		}
		if redacted {
			result.Pending = append(result.Pending, "retained_rebuild_receipts")
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "rebuild_plan_binding", Row: row})
		}
	}

	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM knowledge_rebuild_plans WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "rebuild", After: last}
	} else {
		result.Completed = []string{"rebuild_plan_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "source_receipts", Generation: 1}
	}
	return nil
}

// Retention keeps historical exact-version receipts. A later head, checkpoint,
// or retract cannot invalidate those receipts; current lifecycle state is not
// substituted for their retained source and checkpoint identities.
func soloIntegrityScanSourceReceipts(ctx context.Context, conn *sql.Conn, cursor SoloIntegrityScanCursor, result *SoloIntegrityWorkerResult) error {
	version := cursor.Generation
	if version == 0 {
		version = 1
	}
	if version != 1 && version != 2 {
		return soloIntegrityScanFailure()
	}
	table, horizon := "source_lifecycle_receipts", "0"
	if version == 2 {
		table, horizon = "source_retention_receipts", "state_horizon"
	}
	rows, err := conn.QueryContext(ctx, `SELECT rowid,receipt_id,assertion_id,assertion_version,evidence_id,operation,reason,policy_id,policy_version,integrity_reference,principal,command_id,command_fingerprint,recorded_at,`+horizon+` FROM `+table+` WHERE rowid>? ORDER BY rowid LIMIT 64`, cursor.After)
	if err != nil {
		return err
	}
	defer rows.Close()
	last := cursor.After
	for rows.Next() {
		var row, recorded int64
		var r domain.SourceLifecycleReceipt
		var principal, command, fingerprint string
		if err = rows.Scan(&row, &r.ReceiptID, &r.AssertionID, &r.AssertionVersion, &r.EvidenceID, &r.Operation, &r.Reason, &r.PolicyID, &r.PolicyVersion, &r.IntegrityReference, &principal, &command, &fingerprint, &recorded, &r.StateHorizon); err != nil {
			return err
		}
		last = row
		result.CheckedRows++
		_, normalizeErr := domain.NormalizeSourceLifecycle(domain.SourceLifecycle{Version: int(version), AssertionID: r.AssertionID, AssertionVersion: r.AssertionVersion, CommandID: command, Operation: r.Operation, Reason: r.Reason})
		policy := domain.SourceLifecyclePolicy
		if version == 2 {
			policy = domain.SourceRetentionPolicy
		}
		valid := normalizeErr == nil && domain.ValidateID(r.ReceiptID) == nil && domain.ValidateID(r.EvidenceID) == nil && domain.ValidateID(r.IntegrityReference) == nil && scopepolicy.Text(principal) && validSHA256(fingerprint) && recorded > 0 && r.PolicyID == policy && r.PolicyVersion == int(version) && r.StateHorizon >= 0
		var bound bool
		if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id JOIN intake_events i ON i.receipt_id=e.evidence_id WHERE v.assertion_id=? AND v.version=? AND v.evidence_id=? AND e.evidence_version=1)`, r.AssertionID, r.AssertionVersion, r.EvidenceID).Scan(&bound); err != nil {
			return err
		}
		valid = valid && bound
		var collisions int
		if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT receipt_id,integrity_reference,principal,command_id FROM source_lifecycle_receipts UNION ALL SELECT receipt_id,integrity_reference,principal,command_id FROM source_retention_receipts) WHERE receipt_id=? OR integrity_reference=? OR (principal=? AND command_id=?)`, r.ReceiptID, r.IntegrityReference, principal, command).Scan(&collisions); err != nil {
			return err
		}
		valid = valid && collisions == 1
		var stateEvent bool
		var sequence int64
		if err = conn.QueryRowContext(ctx, `SELECT event_type IN ('state.change/1','state.compensation/1'),rowid FROM intake_events WHERE receipt_id=?`, r.EvidenceID).Scan(&stateEvent, &sequence); err == sql.ErrNoRows {
			valid = false
		} else if err != nil {
			return err
		}
		if r.StateHorizon > 0 || (version == 2 && stateEvent && (r.Operation == "expire" || r.Operation == "delete")) {
			var retained bool
			if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM state_retention_checkpoints WHERE horizon_sequence=?)`, r.StateHorizon).Scan(&retained); err != nil {
				return err
			}
			valid = valid && version == 2 && stateEvent && (r.Operation == "expire" || r.Operation == "delete") && r.StateHorizon >= sequence && retained
		}
		if r.Operation == "retain_receipt" || r.Operation == "delete" {
			var marker, erased bool
			if err = conn.QueryRowContext(ctx, `SELECT i.payload_state='receipt' AND i.envelope=json_object('type','quipu.source-retention-receipt/1','receipt_id',?),EXISTS(SELECT 1 FROM erasure_payload_redactions e WHERE e.object_kind='source' AND e.object_id=i.receipt_id AND e.object_revision=1 AND i.payload_state='receipt' AND i.envelope=e.marker) FROM intake_events i WHERE i.receipt_id=?`, r.ReceiptID, r.EvidenceID).Scan(&marker, &erased); err == sql.ErrNoRows {
				valid = false
			} else if err != nil {
				return err
			}
			valid = valid && (marker || erased)
			if erased {
				result.Pending = append(result.Pending, "retained_source_erasure")
			}
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "source_receipt_binding", Row: row})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "source_receipts", Generation: version, After: last}
	} else if version == 1 {
		result.Next = &SoloIntegrityScanCursor{Phase: "source_receipts", Generation: 2}
		result.Completed = []string{"source_lifecycle_receipt_bindings"}
	} else {
		result.Completed = []string{"source_retention_receipt_bindings"}
		result.Next = &SoloIntegrityScanCursor{Phase: "erasure_receipts"}
	}
	return nil
}

// A sealed closure can exceed the application buffer budget. Hash its canonical
// JSON one bounded row at a time, in the original erasureClosure field order.
func soloIntegrityErasureStream(ctx context.Context, conn *sql.Conn, receipt string, digest hash.Hash, query string, limit int, scan func(*sql.Rows) (any, bool, error)) (count int, valid bool, err error) {
	rows, err := conn.QueryContext(ctx, query+" LIMIT ?", receipt, limit+1)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		if e := rows.Close(); err == nil {
			err = e
		}
	}()
	valid = true
	for rows.Next() {
		count++
		if count > limit {
			return count, false, soloIntegrityScanFailure()
		}
		value, bound, e := scan(rows)
		if e != nil {
			return count, false, e
		}
		valid = valid && bound
		raw, e := json.Marshal(value)
		if e != nil || len(raw) > 32768 {
			return count, false, soloIntegrityScanFailure()
		}
		if count > 1 {
			digest.Write([]byte(","))
		}
		digest.Write(raw)
	}
	return count, valid, rows.Err()
}

// A sealed manifest digest proves the inventory, not that every physical copy
// family was verified. Keep omitted families explicit on the same bounded page.
func soloIntegrityErasureCopyInventory(kind string, result *SoloIntegrityWorkerResult) bool {
	switch kind {
	case "state_projection", "state_view":
		return true // covered by state_erasure_copies
	case "source", "evidence", "assertion", "atom", "atom_event",
		"knowledge", "knowledge_command", "episode", "representation", "representation_derivation",
		"state_effect", "state_checkpoint", "maintenance_job", "memory_candidate", "memory_effect",
		"selection", "selection_event", "history_capture", "history_record", "contradiction_command",
		"supersession_command", "temporal", "composition", "composition_notification", "temporal_composition",
		"cutover_receipt", "cutover_decision", "consolidation_plan", "consolidation_selection",
		"knowledge_rebuild_plan", "working_context", "usage_outcome", "procedure", "solo_payload":
		pending := "erasure_copy_bindings_" + kind
		if !slices.Contains(result.Pending, pending) {
			result.Pending = append(result.Pending, pending)
		}
		return true
	default:
		return false
	}
}

func soloIntegrityScanErasureReceipts(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	// Read only scalar sizes before the driver materializes retained text. A
	// damaged snapshot need not obey the live schema's CHECK constraints.
	if err := soloIntegrityErasureTextPreflight(ctx, conn, after); err != nil {
		return err
	}
	var r domain.ErasureReceipt
	var principal, fingerprint string
	var targets int
	var recorded int64
	err := conn.QueryRowContext(ctx, `SELECT sequence,version,core_id,receipt_id,command_id,policy_id,policy_version,policy_epoch,target_count,object_count,edge_count,closure_fingerprint,recorded_at,principal,command_fingerprint FROM erasure_receipts WHERE sequence>? ORDER BY sequence LIMIT 1`, after).Scan(&r.Sequence, &r.Version, &r.CoreID, &r.ReceiptID, &r.CommandID, &r.PolicyID, &r.PolicyVersion, &r.PolicyEpoch, &targets, &r.ObjectCount, &r.EdgeCount, &r.ClosureFingerprint, &recorded, &principal, &fingerprint)
	if err == sql.ErrNoRows {
		result.Completed = []string{"erasure_sealed_closure_bindings"}
		if err = soloIntegrityRetentionErasureEmpty(ctx, conn, result); err != nil {
			return err
		}
		if err = soloIntegrityPendingWorkEmpty(ctx, conn, result); err != nil {
			return err
		}
		result.Next = &SoloIntegrityScanCursor{Phase: "retention_erasure_inventory"}
		return nil
	}
	if err != nil {
		return err
	}
	result.CheckedRows = 1
	valid := r.Version == 1 && domain.ValidateID(r.CoreID) == nil && domain.ValidateID(r.ReceiptID) == nil && r.PolicyEpoch > 0 && recorded > 0 && scopepolicy.Text(principal) && validSHA256(fingerprint) && validSHA256(r.ClosureFingerprint) && targets >= 1 && targets <= domain.ErasureMaxTargets && r.ObjectCount >= 1 && r.ObjectCount <= domain.ErasureMaxObjects && r.EdgeCount >= 0 && r.EdgeCount <= domain.ErasureMaxEdges
	var core string
	if err = conn.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&core); err != nil {
		return err
	}
	valid = valid && core == r.CoreID
	rows, err := conn.QueryContext(ctx, `SELECT 'source_root',s.source_receipt_id,s.expected_version,EXISTS(SELECT 1 FROM assertion_versions v JOIN assertion_versions first ON first.assertion_id=v.assertion_id AND first.version=1 WHERE v.assertion_id=s.assertion_id AND v.version=s.expected_version AND first.evidence_id=s.source_receipt_id) FROM erasure_source_roots s WHERE receipt_id=?1
 UNION ALL SELECT 'atom',a.atom_id,a.expected_revision,EXISTS(SELECT 1 FROM events e WHERE e.atom_id=a.atom_id AND e.atom_revision=a.expected_revision) FROM erasure_atom_roots a WHERE receipt_id=?1
 UNION ALL SELECT 'working_context',w.context_id,w.expected_revision,EXISTS(SELECT 1 FROM working_context_versions v WHERE v.context_id=w.context_id AND v.revision=w.expected_revision) FROM erasure_working_context_roots w WHERE receipt_id=?1
 UNION ALL SELECT 'procedure',p.candidate_id,p.expected_revision,EXISTS(SELECT 1 FROM procedure_versions v WHERE v.candidate_id=p.candidate_id AND v.revision=p.expected_revision) FROM erasure_procedure_roots p WHERE receipt_id=?1 ORDER BY 1,2 LIMIT 33`, r.ReceiptID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var t domain.ErasureTarget
		var bound bool
		if err = rows.Scan(&t.Kind, &t.ID, &t.ExpectedRevision, &bound); err != nil {
			rows.Close()
			return err
		}
		valid = valid && bound
		r.Targets = append(r.Targets, t)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	_, normalizeErr := domain.NormalizeErasure(domain.ErasureRequest{Version: r.Version, CommandID: r.CommandID, PolicyID: r.PolicyID, PolicyVersion: r.PolicyVersion, Targets: r.Targets})
	valid = valid && normalizeErr == nil && len(r.Targets) == targets
	digest := sha256.New()
	digest.Write([]byte(`{"objects":[`))
	objects, bound, err := soloIntegrityErasureStream(ctx, conn, r.ReceiptID, digest, `SELECT object_kind,object_id,object_revision,binding_hash FROM erasure_objects WHERE receipt_id=? ORDER BY object_kind,object_id,object_revision`, domain.ErasureMaxObjects, func(rows *sql.Rows) (any, bool, error) {
		var o erasureObject
		err := rows.Scan(&o.Kind, &o.ID, &o.Revision, &o.BindingHash)
		known := soloIntegrityErasureCopyInventory(o.Kind, result)
		return o, known && scopepolicy.Text(o.ID) && len(o.ID) <= 256 && o.Revision > 0 && validSHA256(o.BindingHash), err
	})
	if err != nil {
		return err
	}
	valid = valid && bound && objects == r.ObjectCount
	digest.Write([]byte(`],"edges":[`))
	edges, bound, err := soloIntegrityErasureStream(ctx, conn, r.ReceiptID, digest, `SELECT e.parent_kind,e.parent_id,e.parent_revision,e.child_kind,e.child_id,e.child_revision,EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=e.receipt_id AND o.object_kind=e.parent_kind AND o.object_id=e.parent_id AND o.object_revision=e.parent_revision),EXISTS(SELECT 1 FROM erasure_objects o WHERE o.receipt_id=e.receipt_id AND o.object_kind=e.child_kind AND o.object_id=e.child_id AND o.object_revision=e.child_revision) FROM erasure_edges e WHERE receipt_id=? ORDER BY parent_kind,parent_id,parent_revision,child_kind,child_id,child_revision`, domain.ErasureMaxEdges, func(rows *sql.Rows) (any, bool, error) {
		var e erasureEdge
		var from, to bool
		err := rows.Scan(&e.From.Kind, &e.From.ID, &e.From.Revision, &e.To.Kind, &e.To.ID, &e.To.Revision, &from, &to)
		return e, from && to, err
	})
	if err != nil {
		return err
	}
	valid = valid && bound && edges == r.EdgeCount
	digest.Write([]byte(`],"authorities":[`))
	authorities, bound, err := soloIntegrityErasureStream(ctx, conn, r.ReceiptID, digest, `SELECT subject_kind,subject_id,subject_revision,memberships,binding_hash FROM erasure_authorities WHERE receipt_id=? ORDER BY subject_kind,subject_id,subject_revision`, domain.ErasureMaxObjects, func(rows *sql.Rows) (any, bool, error) {
		var a erasureAuthority
		var members string
		err := rows.Scan(&a.Kind, &a.ID, &a.Revision, &members, &a.BindingHash)
		if err != nil {
			return nil, false, err
		}
		if len(members) > 16384 {
			return nil, false, soloIntegrityScanFailure()
		}
		bound := json.Unmarshal([]byte(members), &a.Scopes) == nil && domain.ValidateID(a.ID) == nil && a.Revision > 0 && validSHA256(a.BindingHash)
		if a.Kind == "atom" {
			bound = bound && len(a.Scopes) == 0
			a.Scopes = nil
		} else {
			scopes, e := knowledgeScopes(members)
			bound = bound && e == nil && slices.Equal(scopes, a.Scopes)
		}
		raw, err := json.Marshal(struct {
			Subject erasureObjectKey `json:"subject"`
			Scopes  []string         `json:"scopes,omitempty"`
		}{a.erasureObjectKey, a.Scopes})
		return a, bound && knowledgeHash(raw) == a.BindingHash, err
	})
	if err != nil {
		return err
	}
	digest.Write([]byte(`]}`))
	valid = valid && bound && authorities >= 1 && hex.EncodeToString(digest.Sum(nil)) == r.ClosureFingerprint
	var gc bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_gc WHERE receipt_id=? AND revision>0 AND phase IN ('payloads','compact','backups','complete') AND payload_rows_done>=0 AND payload_bytes_removed>=0 AND updated_at>0 AND pending_reason IN ('none','busy','budget','disk_full','io','backup_horizon_unknown') AND (free_pages IS NULL OR free_pages>=0) AND (wal_bytes IS NULL OR wal_bytes>=0) AND (backup_expiry_at IS NULL OR backup_expiry_at>0) AND (phase!='complete' OR (pending_reason='none' AND free_pages=0 AND wal_bytes=0 AND backup_expiry_at<=updated_at)))`, r.ReceiptID).Scan(&gc); err != nil {
		return err
	}
	valid = valid && gc
	if !valid {
		result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "erasure_receipt_binding", Row: r.Sequence})
	}
	result.Next = &SoloIntegrityScanCursor{Phase: "erasure_receipts", After: r.Sequence}
	return nil
}

func soloIntegrityRebuildReferences(ctx context.Context, conn *sql.Conn, p rebuildPlan, redacted bool) (bool, error) {
	var bounded bool
	err := conn.QueryRowContext(ctx, `SELECT rowid>0 AND length(CAST(source_refs AS BLOB))<=8192 FROM knowledge_rebuild_reference_sets WHERE principal=? AND command_id=?`, p.Principal, p.Command).Scan(&bounded)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil || !bounded {
		return false, err
	}
	// Check scalar sizes before Scan can copy a corrupt child into Go memory.
	// Inventory remains physical: invalid kinds and nonpositive rows cannot be
	// hidden by a join to their retained source versions.
	err = conn.QueryRowContext(ctx, `SELECT count(*) BETWEEN 2 AND 33 AND coalesce(min(rowid>0 AND source_kind IN('assertion','knowledge') AND length(CAST(source_id AS BLOB))=36 AND source_revision BETWEEN 1 AND ?),0) FROM knowledge_rebuild_references WHERE principal=? AND command_id=?`, domain.MaxKnowledgeRevisions, p.Principal, p.Command).Scan(&bounded)
	if err != nil || !bounded {
		return false, err
	}
	var manifest string
	err = conn.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_sets WHERE principal=? AND command_id=?`, p.Principal, p.Command).Scan(&manifest)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(manifest) > 8192 {
		return false, soloIntegrityScanFailure()
	}
	rows, err := conn.QueryContext(ctx, `SELECT r.source_kind,r.source_id,r.source_revision,CASE r.source_kind WHEN 'assertion' THEN EXISTS(SELECT 1 FROM assertion_versions v WHERE v.assertion_id=r.source_id AND v.version=r.source_revision) WHEN 'knowledge' THEN EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=r.source_id AND v.revision=r.source_revision) ELSE 0 END FROM knowledge_rebuild_references r WHERE principal=? AND command_id=? ORDER BY source_kind,source_id,source_revision LIMIT 34`, p.Principal, p.Command)
	if err != nil {
		return false, err
	}
	refs := []rebuildReference{}
	valid := true
	for rows.Next() {
		var r rebuildReference
		var retained bool
		if err = rows.Scan(&r.Kind, &r.ID, &r.Revision, &retained); err != nil {
			rows.Close()
			return false, err
		}
		valid = valid && retained && domain.ValidateID(r.ID) == nil && r.Revision >= 1 && r.Revision <= domain.MaxKnowledgeRevisions
		refs = append(refs, r)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	canonical, _ := json.Marshal(refs)
	valid = valid && len(refs) >= 2 && len(refs) <= 33 && string(canonical) == manifest && slices.Contains(refs, rebuildReference{"knowledge", p.Target, int64(p.Revision)})
	if !redacted {
		var expected string
		if err = conn.QueryRowContext(ctx, `SELECT source_refs FROM knowledge_rebuild_reference_values WHERE principal=? AND command_id=?`, p.Principal, p.Command).Scan(&expected); err != nil {
			return false, err
		}
		valid = valid && expected == manifest
	}
	return valid, nil
}

func soloIntegrityFTSTokens(ctx context.Context, source, reference *sql.Conn, vocab string, row int64) (valid bool, err error) {
	actual, err := source.QueryContext(ctx, "SELECT term,col,offset FROM temp."+vocab+" WHERE doc=? ORDER BY term,col,offset", row)
	if err != nil {
		return false, err
	}
	defer func() {
		if e := actual.Close(); err == nil {
			err = e
		}
	}()
	expected, err := reference.QueryContext(ctx, "SELECT term,col,offset FROM expected_vocab WHERE doc=? ORDER BY term,col,offset", row)
	if err != nil {
		return false, err
	}
	defer func() {
		if e := expected.Close(); err == nil {
			err = e
		}
	}()
	valid = true
	for {
		a, e := actual.Next(), expected.Next()
		if a != e {
			valid = false
		}
		if !a && !e {
			break
		}
		var at, ac, et, ec string
		var ao, eo int64
		if a {
			if err = actual.Scan(&at, &ac, &ao); err != nil {
				return false, err
			}
		}
		if e {
			if err = expected.Scan(&et, &ec, &eo); err != nil {
				return false, err
			}
		}
		if at != et || ac != ec || ao != eo {
			valid = false
		}
	}
	if err = actual.Err(); err != nil {
		return false, err
	}
	if err = expected.Err(); err != nil {
		return false, err
	}
	return valid, nil
}

// Exact retained barrier proof is metadata-only. A proof read error is never
// converted to a successful finding: the serving helper deliberately normalizes
// native read errors as integrity failures, so the entire worker step must fail.
func soloIntegrityScanWithdrawalBarriers(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT rowid,command_id,target_ref_id,revision,reason_payload_id FROM solo_support_barriers WHERE rowid>? ORDER BY rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	type barrier struct {
		row, revision        int64
		command, ref, reason string
	}
	page := make([]barrier, 0, 64)
	for rows.Next() {
		var b barrier
		if err = rows.Scan(&b.row, &b.command, &b.ref, &b.revision, &b.reason); err != nil {
			rows.Close()
			return err
		}
		page = append(page, b)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	last := after
	for _, b := range page {
		if err = soloSupportProof(ctx, tx, b.command, b.reason, b.ref, b.revision); err != nil {
			return err
		}
		last = b.row
		result.CheckedRows++
	}
	var more bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_support_barriers WHERE rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "withdrawal_barriers", After: last}
	} else {
		result.Completed = []string{"withdrawal_exact_retained_barriers"}
		result.Next = &SoloIntegrityScanCursor{Phase: "outbox"}
	}
	return nil
}

// soloIntegrityScanStateErasureCopies verifies retained identities before it
// compares erased fields inside SQLite. Original sealed content never enters Go.
// Pending GC is reported separately from corruption and from replay coverage.
func soloIntegrityScanStateErasureCopies(ctx context.Context, conn *sql.Conn, after int64, result *SoloIntegrityWorkerResult) error {
	rows, err := conn.QueryContext(ctx, `SELECT o.rowid,o.object_kind,o.object_id,o.object_revision,o.binding_hash,
 c.project_scope,c.entity_kind,c.entity_id,c.copy_kind,c.copy_id,c.copy_revision,
 coalesce(p.revision,v.revision),coalesce(p.source_sequence,v.source_sequence),coalesce(p.updated_at,0),coalesce(v.payload_hash,''),
 m.copy_kind,m.copy_id,m.copy_revision,m.receipt_id,m.object_kind,m.object_id,m.object_revision,m.payload_bytes,m.redacted_at,
 coalesce(mr.recorded_at,0),
 CASE WHEN m.receipt_id IS NULL THEN 0 WHEN o.object_kind='state_projection' THEN p.status IS m.marker AND p.detail IS m.marker ELSE v.payload IS m.marker END,
 (SELECT count(*) FROM erasure_operational_copies x WHERE x.receipt_id=o.receipt_id AND x.object_kind=o.object_kind AND x.object_id=o.object_id AND x.object_revision=o.object_revision),
 EXISTS(SELECT 1 FROM erasure_objects mo WHERE mo.receipt_id=m.receipt_id AND mo.object_kind=m.object_kind AND mo.object_id=m.object_id AND mo.object_revision=m.object_revision)
 FROM erasure_objects o
 LEFT JOIN erasure_operational_copies c ON c.receipt_id=o.receipt_id AND c.object_kind=o.object_kind AND c.object_id=o.object_id AND c.object_revision=o.object_revision
 LEFT JOIN state_projection p ON o.object_kind='state_projection' AND p.project_scope=c.project_scope AND p.kind=c.entity_kind AND p.entity_id=c.entity_id AND p.revision=c.copy_revision
 LEFT JOIN state_retention_views v ON o.object_kind='state_view' AND v.project_scope=c.project_scope AND v.kind=c.entity_kind AND v.entity_id=c.entity_id AND v.horizon_sequence=c.copy_revision
 LEFT JOIN erasure_operational_redactions m ON m.copy_kind=c.copy_kind AND m.copy_id=c.copy_id AND m.copy_revision=c.copy_revision
 LEFT JOIN erasure_receipts mr ON mr.receipt_id=m.receipt_id
 WHERE o.object_kind IN ('state_projection','state_view') AND o.rowid>? ORDER BY o.rowid LIMIT 64`, after)
	if err != nil {
		return err
	}
	last := after
	pending := false
	for rows.Next() {
		var row, rev, updated, recorded, count int64
		var kind, id, binding, hash string
		var project, entityKind, entity, copyKind, copyID, markerKind, markerID, markerReceipt, markerObjectKind, markerObjectID sql.NullString
		var copyRev, actualRev, source, markerRev, markerObjectRev, payloadBytes, redacted sql.NullInt64
		var equal, sealed bool
		if err = rows.Scan(&row, &kind, &id, &rev, &binding, &project, &entityKind, &entity, &copyKind, &copyID, &copyRev, &actualRev, &source, &updated, &hash,
			&markerKind, &markerID, &markerRev, &markerReceipt, &markerObjectKind, &markerObjectID, &markerObjectRev, &payloadBytes, &redacted, &recorded, &equal, &count, &sealed); err != nil {
			break
		}
		result.CheckedRows++
		last = row
		valid := count == 1 && copyKind.Valid && copyKind.String == kind && copyID.Valid && copyID.String == id && copyRev.Valid && copyRev.Int64 == rev && project.Valid && entityKind.Valid && entity.Valid && actualRev.Valid && source.Valid && actualRev.Int64 > 0 && source.Int64 > 0 && rev > 0 && id == erasureStateID(project.String, entityKind.String, entity.String)
		var image any
		if kind == "state_projection" {
			valid = valid && actualRev.Int64 == rev && updated > 0
			image = struct {
				Project, Kind, Entity     string
				Revision, Source, Updated int64
			}{project.String, entityKind.String, entity.String, actualRev.Int64, source.Int64, updated}
		} else {
			valid = valid && rev >= source.Int64 && validSHA256(hash)
			image = struct {
				Project, Kind, Entity     string
				Horizon, Revision, Source int64
				Hash                      string
			}{project.String, entityKind.String, entity.String, rev, actualRev.Int64, source.Int64, hash}
		}
		raw, marshalErr := json.Marshal(struct {
			Object  erasureObjectKey `json:"object"`
			Binding any              `json:"binding"`
		}{erasureObjectKey{kind, id, rev}, image})
		if marshalErr != nil {
			err = marshalErr
			break
		}
		valid = valid && knowledgeHash(raw) == binding
		if markerReceipt.Valid {
			valid = valid && markerKind.String == kind && markerID.String == id && markerRev.Int64 == rev && markerObjectKind.String == kind && markerObjectID.String == id && markerObjectRev.Int64 == rev && payloadBytes.Valid && payloadBytes.Int64 >= 0 && payloadBytes.Int64 <= 131072 && redacted.Valid && redacted.Int64 >= recorded && recorded > 0 && sealed && equal
		} else if valid {
			pending = true
		}
		if !valid {
			result.Findings = append(result.Findings, SoloIntegrityFinding{Code: "state_erasure_copy_binding", Row: row})
		}
	}
	if err == nil {
		err = rows.Err()
	}
	closeErr := rows.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if pending {
		result.Pending = append(result.Pending, "state_erasure_gc")
	}
	var more bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE object_kind IN ('state_projection','state_view') AND rowid>?)`, last).Scan(&more); err != nil {
		return err
	}
	if more {
		result.Next = &SoloIntegrityScanCursor{Phase: "state_erasure_copies", After: last}
	} else {
		result.Completed = append(result.Completed, "state_erasure_copy_bindings")
		result.Next = &SoloIntegrityScanCursor{Phase: "reindex"}
	}
	return nil
}
