// Package store is the isolated SQLite/cgo persistence boundary.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ajadi/quipu3/internal/domain"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
	_ "github.com/mattn/go-sqlite3"
)

const ApplicationID = 0x51555033

//go:embed migrations/*.sql
var migrationFS embed.FS

// migration is one immutable, forward-only, numbered SQL step (schema contract).
type migration struct {
	version  int
	sql      string
	checksum string
}

var migrations = loadMigrations()

// SchemaVersion is the newest schema this build understands.
var SchemaVersion = len(migrations)

var registerVec sync.Once

func loadMigrations() []migration {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		panic(err)
	}
	var steps []migration
	for _, entry := range entries {
		name := entry.Name()
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			panic("migration file name must start with its version: " + name)
		}
		data, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			panic(err)
		}
		steps = append(steps, migration{version: version, sql: string(data), checksum: fmt.Sprintf("%x", sha256.Sum256(data))})
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].version < steps[j].version })
	for i, step := range steps {
		if step.version != i+1 {
			panic("migration versions must be contiguous from 1")
		}
	}
	return steps
}

type Store struct {
	soloRestoreMu               sync.RWMutex
	soloRestoreConfig           *soloRestoreConfiguration
	soloIntegrityDeliveryMu     sync.RWMutex
	soloIntegrityDeliveryConfig *soloIntegrityDeliveryConfiguration
	authorizationCounters       authorizationCounters
	authority                   authorityGate // fences policy mutations against guarded publication
	db                          *sql.DB
	path                        string
	identity                    string
	owner                       *ownerLock
	// UpgradeBackup is the consistent pre-upgrade copy taken when Open migrated an
	// existing older store; empty when no upgrade happened. It is retained.
	UpgradeBackup string
	// UpgradeIndexRebuilds lists the embedding generations whose vector index that
	// same upgrade rebuilt, so the work is reported and not discovered later.
	UpgradeIndexRebuilds []int64
}

// Open is retained for internal callers, but now has the same ownership boundary
// as OpenOwned. It cannot create a second writable local authority.
func Open(ctx context.Context, path string, create bool) (*Store, error) {
	return OpenOwned(ctx, path, create)
}

// storeStatementCacheSize is the per-connection prepared-statement cache size
// of the Store pool. An integrity operation's own connection runs with no cache,
// so every statement is authorized under its current purpose; tests observing
// executions through an authorizer disable it via registerTestAuthorizer.
const storeStatementCacheSize = "128"

// openStore is deliberately package-private. A Store is write-capable, so every
// production caller must use the owning entry point; test fixtures can exercise
// schema-only behavior through this internal helper without creating authority.
func openStore(ctx context.Context, path string, create bool) (*Store, error) {
	return openStoreWithIdentity(ctx, path, create, "")
}

// identity is reserved by the owner before a new or pre-006 store is initialized.
func openStoreWithIdentity(ctx context.Context, path string, create bool, reserved string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if !create {
		if _, err = os.Stat(abs); errors.Is(err, os.ErrNotExist) {
			return nil, domain.Fail("not_initialized", "database is not initialized; run init")
		} else if err != nil {
			return nil, err
		}
	} else if err = os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		return nil, err
	}
	registerVec.Do(vec.Auto)
	// synchronous=FULL makes every acknowledged WAL commit survive an OS crash
	// or power loss, not only process death (event intake promises durable
	// receipts; atom writes gain the same guarantee).
	// Per-connection statement cache for the pool's repeated queries.
	query := url.Values{"_foreign_keys": {"on"}, "_busy_timeout": {"5000"}, "_txlock": {"immediate"}, "_synchronous": {"FULL"}, "_stmt_cache_size": {storeStatementCacheSize}, "mode": {"rw"}}
	if create {
		query.Set("mode", "rwc")
	}
	db, err := sql.Open(leaseSQLiteDriverName, sqliteFileURI(abs, query))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	backup, err := initializeWithIdentity(ctx, db, abs, migrations, reserved)
	if err != nil {
		db.Close()
		return nil, err
	}
	identity, err := readCoreIdentity(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, path: abs, identity: identity, UpgradeBackup: backup}
	if backup != "" {
		// An upgrade can leave index layouts behind that only the running code can
		// rebuild. Doing it here keeps the cost with the backup and the upgrade report;
		// a failure is loud, and the next open still has the lazy rebuild.
		if s.UpgradeIndexRebuilds, err = s.rebuildStaleIndexes(ctx); err != nil {
			db.Close()
			return nil, err
		}
	}
	return s, nil
}

func sqliteReadOnlyURI(path string) string {
	return sqliteFileURI(path, url.Values{"mode": {"ro"}})
}

// sqliteFileURI escapes a filesystem path as a SQLite file URI. In particular,
// literal '?' and '#' in POSIX paths must not be parsed as URI components.
func sqliteFileURI(path string, query url.Values) string {
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	return (&url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}).String()
}

// initialize creates an empty store or upgrades a recognized older one. An upgrade
// takes a consistent validated, retained VACUUM INTO backup before ordinary migration
// steps. The sole exception is the initial identity boundary: migration 006 and its
// ledger entry commit first, then its identity-preserving recovery copy is taken.
// Each applied range updates its DDL, ledger and version in one transaction.
func initialize(ctx context.Context, db *sql.DB, path string, steps []migration) (string, error) {
	return initializeWithIdentity(ctx, db, path, steps, "")
}

func initializeWithIdentity(ctx context.Context, db *sql.DB, path string, steps []migration, reserved string) (string, error) {
	target := len(steps)
	conn, err := db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	var app, version, objects int
	if err = conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return "", err
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return "", err
	}
	if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&objects); err != nil {
		return "", err
	}
	if (app != 0 && app != ApplicationID) || version > target || version < 0 || (app == 0 && (objects != 0 || version != 0)) || (app == ApplicationID && version == 0) {
		return "", domain.Fail("incompatible_schema", "database is not a supported Quipu3 store")
	}
	if reserved != "" {
		if err = erasureRestoreAvailable(ctx, conn); err != nil {
			return "", err
		}
	}
	if reserved != "" && version >= canonicalIdentityMigrationVersion {
		actual, err := readCoreIdentity(ctx, conn)
		if err != nil {
			return "", err
		}
		if actual != reserved {
			return "", domain.Fail("not_available", "store identity changed during ownership acquisition")
		}
	}
	var backup string
	if version > 0 && version < target {
		if err = verifyLedger(ctx, conn, steps[:version]); err != nil {
			return "", err
		}
	}
	// A recovery copy must be an identity-preserving store. For the one migration
	// that introduces that identity, install it atomically first, then snapshot the
	// resulting v6 store. Later migrations retain the ordinary pre-upgrade backup
	// rule because their source already has a Core identity.
	if version > 0 && version < canonicalIdentityMigrationVersion && target >= canonicalIdentityMigrationVersion {
		version, err = applyMigrationRangeWithIdentity(ctx, conn, version, canonicalIdentityMigrationVersion, steps[version:canonicalIdentityMigrationVersion], reserved)
		if err != nil {
			return backup, err
		}
		if version == canonicalIdentityMigrationVersion {
			if backup, err = backupBeforeUpgrade(ctx, conn, path, version); err != nil {
				return backup, err
			}
		}
	}
	if version < target {
		if version > 0 && backup == "" {
			if backup, err = backupBeforeUpgrade(ctx, conn, path, version); err != nil {
				return backup, err
			}
		}
		version, err = applyMigrationRangeWithIdentity(ctx, conn, version, target, steps[version:], reserved)
		if err != nil {
			return backup, err
		}
	}
	if err = verifyLedger(ctx, conn, steps); err != nil {
		return backup, err
	}
	var integrity string
	if err = conn.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil {
		return backup, err
	}
	if integrity != "ok" {
		return backup, domain.Fail("incompatible_schema", "database integrity check failed")
	}
	rows, err := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return backup, err
	}
	violations := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return backup, rowErr
	}
	if violations {
		return backup, domain.Fail("incompatible_schema", "database contains invalid references")
	}
	var journal, vecVersion string
	if err = conn.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil {
		return backup, err
	}
	if journal != "wal" {
		return backup, domain.Fail("storage_error", "WAL mode is unavailable")
	}
	if err = conn.QueryRowContext(ctx, "SELECT vec_version()").Scan(&vecVersion); err != nil {
		return backup, err
	}
	return backup, nil
}

// applyMigrationRange advances one contiguous range in one transaction. The Core
// identity is inserted before its ledger row, so no committed schema can lack it.
func applyMigrationRange(ctx context.Context, conn *sql.Conn, expected, target int, steps []migration) (int, error) {
	return applyMigrationRangeWithIdentity(ctx, conn, expected, target, steps, "")
}

func applyMigrationRangeWithIdentity(ctx context.Context, conn *sql.Conn, expected, target int, steps []migration, reserved string) (int, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return expected, err
	}
	defer tx.Rollback()
	var current int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return expected, err
	}
	if current != expected {
		if reserved != "" {
			return expected, domain.Fail("not_available", "store changed during ownership acquisition")
		}
		if err = tx.Commit(); err != nil {
			return expected, err
		}
		return current, nil
	}
	if err = applyMigrationSteps(ctx, tx, target, steps, reserved); err != nil {
		return expected, err
	}
	if err = tx.Commit(); err != nil {
		return expected, err
	}
	return target, nil
}

// applyMigrationSteps leaves transaction ownership with the caller. An empty
// identity preserves ordinary random bootstrap; cutover supplies its prebound ID.
func applyMigrationSteps(ctx context.Context, tx *sql.Tx, target int, steps []migration, identity string) error {
	for _, step := range steps {
		if step.version == 41 {
			if err := validateConsolidationReferenceMigration(ctx, tx); err != nil {
				return err
			}
		}
		if step.version == 42 {
			if err := validateCutoverReferenceMigration(ctx, tx); err != nil {
				return err
			}
		}
		if step.version == 44 {
			if err := validateKnowledgeRebuildReferenceMigration(ctx, tx); err != nil {
				return err
			}
		}
		if step.version == 45 {
			if err := validateStateIntakeIdentityMigration(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, step.sql); err != nil {
			return err
		}
		if step.version == canonicalIdentityMigrationVersion {
			if identity == "" {
				var identityErr error
				identity, identityErr = newCoreIdentity()
				if identityErr != nil {
					return identityErr
				}
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO core_metadata(singleton,core_id) VALUES(1,?)", identity); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,checksum) VALUES(?,?)", step.version, step.checksum); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=%d", ApplicationID, target))
	return err
}

// verifyLedger requires the recorded migration ledger to equal this build's steps
// for every version the database claims to have applied.
func verifyLedger(ctx context.Context, conn *sql.Conn, steps []migration) error {
	rows, err := conn.QueryContext(ctx, "SELECT version, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		return domain.Fail("incompatible_schema", "migration ledger is missing")
	}
	defer rows.Close()
	var recorded []migration
	for rows.Next() {
		var m migration
		if err = rows.Scan(&m.version, &m.checksum); err != nil {
			return err
		}
		recorded = append(recorded, m)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(recorded) != len(steps) {
		return domain.Fail("incompatible_schema", "unexpected migration ledger")
	}
	for i, step := range steps {
		if recorded[i].version != step.version || recorded[i].checksum != step.checksum {
			return domain.Fail("incompatible_schema", "migration checksum differs from this build")
		}
	}
	return nil
}

// backupBeforeUpgrade writes a consistent snapshot (including WAL content) next to
// the database and validates it. The backup is never deleted by this code.
func backupBeforeUpgrade(ctx context.Context, conn *sql.Conn, path string, version int) (string, error) {
	if path == "" {
		return "", domain.Fail("storage_error", "cannot back up a store without a file path")
	}
	backup := fmt.Sprintf("%s.v%d-%d.backup", path, version, time.Now().UTC().UnixMicro())
	if _, err := os.Stat(backup); err == nil {
		return "", domain.Fail("storage_error", "backup destination already exists")
	}
	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", backup); err != nil {
		return "", domain.Fail("storage_error", "pre-upgrade backup failed")
	}
	check, err := sql.Open("sqlite3", sqliteReadOnlyURI(backup))
	if err != nil {
		return backup, err
	}
	defer check.Close()
	var integrity string
	var recordedVersion int
	if err = check.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity); err != nil || integrity != "ok" {
		return backup, domain.Fail("storage_error", "pre-upgrade backup failed validation")
	}
	if err = check.QueryRowContext(ctx, "PRAGMA user_version").Scan(&recordedVersion); err != nil || recordedVersion != version {
		return backup, domain.Fail("storage_error", "pre-upgrade backup failed validation")
	}
	return backup, nil
}

func (s *Store) Close() error {
	dbErr := s.db.Close()
	if s.owner == nil {
		return dbErr
	}
	ownerErr := s.owner.Close()
	s.owner = nil
	return errors.Join(dbErr, ownerErr)
}

func micros(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMicro()
}
func fromMicros(t sql.NullInt64) *time.Time {
	if !t.Valid {
		return nil
	}
	v := time.UnixMicro(t.Int64).UTC()
	return &v
}

func (s *Store) Create(ctx context.Context, a domain.Atom, eventID string) error {
	s.authority.Lock()
	defer s.authority.Unlock()
	if a.Value.Version == 0 {
		a.Value = domain.LegacyUnknownValueProfile()
	}
	if err := a.Value.Validate(); err != nil {
		return err
	}
	if err := a.Scope.Validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(a)
	if err != nil {
		return err
	}
	provenance, err := json.Marshal(a.Provenance)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.identity != "" {
		if err = erasureRestoreAvailable(ctx, tx); err != nil {
			return err
		}
		if err = erasureIdentityAvailable(ctx, tx, "atom", a.ID); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO scopes(scope_key,mode,project_id) VALUES(?,?,?) ON CONFLICT(scope_key) DO NOTHING", a.Scope.Key(), a.Scope.Mode, a.Scope.ProjectID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO atoms(id,scope_key,session_id,memory_class,kind,content,created_at,updated_at,valid_from,valid_until,confidence,importance,provenance,status,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, a.ID, a.Scope.Key(), a.SessionID, a.MemoryClass, a.Kind, a.Content, a.CreatedAt.UnixMicro(), a.UpdatedAt.UnixMicro(), micros(a.ValidFrom), micros(a.ValidUntil), a.Confidence, a.Importance, string(provenance), a.Status, a.Revision)
	if err != nil {
		return err
	}
	if err = insertValueProfile(ctx, tx, a); err != nil {
		return err
	}
	for _, tag := range a.Tags {
		if _, err = tx.ExecContext(ctx, "INSERT INTO atom_tags(atom_id,tag) VALUES(?,?)", a.ID, tag); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO events(id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload) VALUES(?,?,?,?,?,'created',?,1,?)`, eventID, eventID, a.Scope.Key(), a.ID, a.Revision, a.CreatedAt.UnixMicro(), string(payload))
	if err != nil {
		return err
	}
	return tx.Commit()
}

const atomColumns = `a.id, sc.mode, sc.project_id, a.session_id, a.memory_class, a.kind, a.content, a.created_at, a.updated_at, a.valid_from, a.valid_until, a.confidence, a.importance, a.provenance, a.access_count, a.last_accessed, a.status, a.revision`

type scanner interface{ Scan(...any) error }

func scanAtom(row scanner, extra ...any) (domain.Atom, error) {
	var a domain.Atom
	var created, updated int64
	var from, until, last sql.NullInt64
	var confidence sql.NullFloat64
	var provenance string
	args := []any{&a.ID, &a.Scope.Mode, &a.Scope.ProjectID, &a.SessionID, &a.MemoryClass, &a.Kind, &a.Content, &created, &updated, &from, &until, &confidence, &a.Importance, &provenance, &a.AccessCount, &last, &a.Status, &a.Revision}
	if err := row.Scan(append(args, extra...)...); err != nil {
		return a, err
	}
	a.CreatedAt = time.UnixMicro(created).UTC()
	a.UpdatedAt = time.UnixMicro(updated).UTC()
	a.ValidFrom = fromMicros(from)
	a.ValidUntil = fromMicros(until)
	a.LastAccessed = fromMicros(last)
	if confidence.Valid {
		a.Confidence = &confidence.Float64
	}
	a.Tags = []string{}
	return a, json.Unmarshal([]byte(provenance), &a.Provenance)
}

func (s *Store) tags(ctx context.Context, a *domain.Atom) error {
	rows, err := s.db.QueryContext(ctx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var tag string
		if err = rows.Scan(&tag); err != nil {
			return err
		}
		a.Tags = append(a.Tags, tag)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	a.Value, err = readValueProfile(ctx, s.db, a.ID)
	return err
}

func (s *Store) Get(ctx context.Context, scope domain.Scope, id string) (domain.Atom, error) {
	if s.identity != "" {
		if err := erasureRestoreAvailable(ctx, s.db); err != nil {
			return domain.Atom{}, err
		}
		if err := erasureIdentityAvailable(ctx, s.db, "atom", id); err != nil {
			return domain.Atom{}, err
		}
	}
	if err := scope.Validate(); err != nil {
		return domain.Atom{}, err
	}
	predicate := " AND a.authorization_model='legacy'"
	// Historical migration fixtures construct an internal, unowned Store against
	// pre-008 schemas. Production Open always migrates and resolves an identity;
	// a modern schema must retain the predicate even for an unowned test handle.
	if s.identity == "" {
		var version int
		if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return domain.Atom{}, err
		}
		if version < 8 {
			predicate = ""
		}
	}
	a, err := scanAtom(s.db.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.scope_key=?"+predicate, id, scope.Key()))
	if errors.Is(err, sql.ErrNoRows) {
		return a, domain.Fail("not_found", "atom not found in this scope")
	}
	if err != nil {
		return a, err
	}
	err = s.tags(ctx, &a)
	return a, err
}

// lexicalFold is the one definition of the fold applied to indexed text and to query
// terms. Indexed text is folded by the atoms.content_folded generated column of
// migration 4, whose expression TestLexicalFoldIsDefinedOnce renders from this same
// table and pins against the live schema, so the two sides cannot drift apart. Russian ё is
// the only pair with evidence: FTS5 does not normalize its input and SQLite's
// precomposed-fold table is Latin-only, so ё never meets е, while a general
// decomposition would also merge й into и (TASK-066 measurement).
var lexicalFold = [...][2]string{{"ё", "е"}, {"Ё", "Е"}}

// foldQueryText applies the fold to query text before it becomes MATCH terms.
func foldQueryText(query string) string {
	for _, pair := range lexicalFold {
		query = strings.ReplaceAll(query, pair[0], pair[1])
	}
	return query
}

// literalQuery makes all user terms literal: operators and quoting cannot change
// query structure. Scope predicates are SQL parameters, independent of FTS text.
func literalQuery(query string) string {
	terms := strings.FieldsFunc(foldQueryText(query), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) })
	for i, term := range terms {
		terms[i] = `"` + strings.ReplaceAll(term, `"`, `""`) + `"`
	}
	return strings.Join(terms, " OR ")
}

func (s *Store) Search(ctx context.Context, r domain.SearchRequest, now time.Time) ([]domain.SearchHit, error) {
	r, err := domain.NormalizeSearch(r)
	if err != nil {
		return nil, err
	}
	hits := []domain.SearchHit{}
	query := literalQuery(r.Query)
	if query == "" {
		return hits, nil
	}
	stmt := "SELECT " + atomColumns + `,bm25(legacy_atom_fts) FROM legacy_atom_fts JOIN atoms a ON a.rowid=legacy_atom_fts.rowid JOIN scopes sc ON sc.scope_key=a.scope_key WHERE legacy_atom_fts MATCH ? AND a.scope_key=? AND a.authorization_model='legacy' AND a.status='active' AND (a.valid_from IS NULL OR a.valid_from<=?) AND (a.valid_until IS NULL OR a.valid_until>?)`
	args := []any{query, r.Scope.Key(), now.UnixMicro(), now.UnixMicro()}
	filters, filterArgs := structuredFilters(r)
	stmt += filters
	args = append(args, filterArgs...)
	stmt += " ORDER BY bm25(legacy_atom_fts),a.id LIMIT ?"
	args = append(args, r.Limit)
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var score float64
		a, err := scanAtom(rows, &score)
		if err != nil {
			rows.Close()
			return nil, err
		}
		hits = append(hits, domain.SearchHit{Atom: a, Score: -score})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range hits {
		if err = s.tags(ctx, &hits[i].Atom); err != nil {
			return nil, err
		}
	}
	return hits, nil
}

func (s *Store) Stats(ctx context.Context, scope domain.Scope) (domain.Stats, error) {
	result := domain.Stats{SchemaVersion: SchemaVersion}
	if err := scope.Validate(); err != nil {
		return result, err
	}
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM atoms WHERE scope_key=? AND authorization_model='legacy'),(SELECT count(*) FROM events e JOIN atoms a ON a.id=e.atom_id WHERE e.scope_key=? AND a.authorization_model='legacy')`, scope.Key(), scope.Key()).Scan(&result.Atoms, &result.Events)
	return result, err
}
