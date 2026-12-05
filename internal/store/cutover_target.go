package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

var errCutoverTarget = errors.New("cutover target creation or recovery refused")

const cutoverTargetMaxBytes = 1 << 30

type cutoverTargetIdentity struct {
	Device, Inode uint64
}

type cutoverTargetEvent struct {
	Kind, Path, CoreID, OwnerRoot, StageName string
	Parent, File, OwnerParent, OwnerFile     cutoverTargetIdentity
}

type cutoverTargetState struct {
	Intent        cutoverTargetEvent
	Published     bool
	SQLiteStarted bool
}

// The owner root is fixed by trusted composition to the SAME namespace used by
// ordinary local Core ownership. Choosing arbitrary alternative owner roots
// would bypass exclusion. All roots already exist; this primitive creates none.
// UID-0 / CAP_DAC_OVERRIDE content AND namespace actors, including ordinary
// OpenOwned callers, must be trusted/quiescent for the entire handle lifetime.
// OpenOwned currently initializes before its owner lock, so that entry point
// does not protect an empty target from a competing same-UID initializer.
// Recovery permits one bounded SQLite DELETE journal only for the exact prior
// SQLiteStarted target. WAL/SHM, super-journals and malformed nonzero journal
// headers refuse. This does not implement public apply or target completeness.
type cutoverTarget struct {
	db      *sql.DB
	files   cutoverTargetFiles
	state   cutoverTargetState
	core    string
	journal *cutoverJournal
	run     string
}

type cutoverTargetFiles interface {
	publish(context.Context, func(context.Context, json.RawMessage) error, func(context.Context, cutoverTargetEvent) error) (cutoverTargetState, bool, error)
	check(context.Context) error
	recoveryInfo() *cutoverTargetRecovery
	finishRecovery(context.Context) error
	releaseLeases()
	size() (int64, error)
	close() error
}

func advanceCutoverTarget(state **cutoverTargetState, event cutoverTargetEvent, manifest *cutoverJournalManifest, direction string) error {
	if manifest == nil || direction != "target_admission_started" || event.Path != manifest.TargetPath || event.CoreID != manifest.TargetCoreID ||
		!canonicalCutoverID(event.CoreID) || !cutoverJournalPath(event.OwnerRoot) || !cutoverTargetStageName(event.StageName) ||
		event.Parent.Device == 0 || event.Parent.Inode == 0 || event.File.Device != event.Parent.Device || event.File.Inode == 0 ||
		event.OwnerParent.Device == 0 || event.OwnerParent.Inode == 0 || event.OwnerFile.Device != event.OwnerParent.Device || event.OwnerFile.Inode == 0 ||
		event.File == event.OwnerFile || event.Parent == event.OwnerParent {
		return errCutoverJournalState
	}
	if event.Kind == "create_intent" {
		if *state != nil {
			return errCutoverJournalState
		}
		*state = &cutoverTargetState{Intent: event}
		return nil
	}
	if *state == nil {
		return errCutoverJournalState
	}
	expected := (*state).Intent
	expected.Kind = event.Kind
	if expected != event {
		return errCutoverJournalState
	}
	switch event.Kind {
	case "published":
		if (*state).Published || (*state).SQLiteStarted {
			return errCutoverJournalState
		}
		(*state).Published = true
	case "sqlite_open_started":
		if !(*state).Published || (*state).SQLiteStarted {
			return errCutoverJournalState
		}
		(*state).SQLiteStarted = true
	default:
		return errCutoverJournalState
	}
	return nil
}

func cutoverTargetStageName(name string) bool {
	return len(name) == 46 && strings.HasPrefix(name, ".quipu-target-") && strings.Trim(name[14:], "0123456789abcdef") == ""
}

// openDatabase is called only after owner acquisition and the durable published
// and sqlite_open_started records. Neither opening nor recovery runs initialize,
// migrations, bootstrap, identity repair, or import. The caller authorizes those
// distinct actions under the coordinator and uses their own WritePolicy seams.
func (t *cutoverTarget) openDatabase(ctx context.Context, path string) error {
	if err := t.files.check(ctx); err != nil {
		return err
	}
	size, err := t.files.size()
	if err != nil || size < 0 || size > cutoverTargetMaxBytes {
		return errCutoverTarget
	}
	registerVec.Do(vec.Auto)
	recovery := t.files.recoveryInfo()
	if size != 0 && (recovery == nil || !recovery.Hot) {
		query := url.Values{"mode": {"ro"}, "immutable": {"1"}, "_query_only": {"on"}, "_foreign_keys": {"on"}, "_busy_timeout": {"50"}}
		db, err := sql.Open("sqlite3", sqliteFileURI(path, query))
		if err != nil {
			return errCutoverTarget
		}
		db.SetMaxOpenConns(1)
		err = validateCutoverTargetSchema(ctx, db, t.core)
		closeErr := db.Close()
		if err != nil || closeErr != nil {
			return errCutoverTarget
		}
	}
	if err = t.files.check(ctx); err != nil {
		return err
	}
	// Read leases established quiescence; they cannot coexist with our SQLite
	// writer. Protected root-owned paths and the explicit privileged-writer
	// boundary govern the remaining handle lifetime. Owner flock stays held.
	t.files.releaseLeases()
	query := url.Values{"mode": {"rw"}, "_foreign_keys": {"on"}, "_busy_timeout": {"50"}, "_txlock": {"immediate"}, "_journal_mode": {"DELETE"}, "_synchronous": {"FULL"}}
	db, err := sql.Open("sqlite3", sqliteFileURI(path, query))
	if err != nil {
		return errCutoverTarget
	}
	t.db = db
	db.SetMaxOpenConns(1)
	if err = db.PingContext(ctx); err != nil {
		return errCutoverTarget
	}
	if recovery != nil {
		// A schema read forces SQLite's pager to recover a hot journal. No
		// immutable reader may validate partially written database pages first.
		var version int
		if db.QueryRowContext(ctx, "PRAGMA schema_version").Scan(&version) != nil {
			return errCutoverTarget
		}
		if !recovery.Hot {
			// SQLite itself removes an ignored zero-header journal under its
			// RESERVED lock when moving from TRUNCATE back to DELETE. These
			// connection-local modes do not rewrite any database pages.
			for _, mode := range []string{"TRUNCATE", "DELETE"} {
				var actual string
				if db.QueryRowContext(ctx, "PRAGMA journal_mode="+mode).Scan(&actual) != nil || actual != strings.ToLower(mode) {
					return errCutoverTarget
				}
			}
		}
		if err = t.files.finishRecovery(ctx); err != nil {
			return err
		}
		size, err = t.files.size()
		if err != nil || recovery.Hot && recovery.OriginalPages == 0 && size != 0 || recovery.Hot && recovery.OriginalPages != 0 && size == 0 {
			return errCutoverTarget
		}
		if size != 0 {
			if err = validateCutoverTargetSchema(ctx, db, t.core); err != nil {
				return err
			}
		}
	}
	return t.files.check(ctx)
}

func validateCutoverTargetSchema(ctx context.Context, db *sql.DB, identity string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return errCutoverTarget
	}
	defer conn.Close()
	var app, version int
	var integrity string
	if conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != ApplicationID ||
		conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil || version != len(migrations) ||
		validateCutoverTargetDefinitions(ctx, conn) != nil ||
		conn.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrity) != nil || integrity != "ok" {
		return errCutoverTarget
	}
	var actual string
	if conn.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&actual) != nil || actual != identity {
		return errCutoverTarget
	}
	rows, err := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return errCutoverTarget
	}
	defer rows.Close()
	if rows.Next() || rows.Err() != nil {
		return errCutoverTarget
	}
	return ctx.Err()
}

// A version and ledger are claims, not proof that the constraints and triggers
// still match this binary. Authenticate every built-in definition before reading
// target tables. Additional derived objects may survive replay, but unknown
// triggers and temporary objects cannot participate in the next target action.
func validateCutoverTargetDefinitions(ctx context.Context, conn *sql.Conn) error {
	var temporary int
	if conn.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM sqlite_temp_schema LIMIT 1)").Scan(&temporary) != nil || temporary != 0 {
		return errCutoverTarget
	}
	actual, err := readCutoverSchema(ctx, conn)
	if err != nil {
		return errCutoverTarget
	}
	referenceDB, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return errCutoverTarget
	}
	defer referenceDB.Close()
	reference, err := referenceDB.Conn(ctx)
	if err != nil {
		return errCutoverTarget
	}
	defer reference.Close()
	if _, err = applyMigrationRange(ctx, reference, 0, len(migrations), migrations); err != nil {
		return errCutoverTarget
	}
	expected, err := readCutoverSchema(ctx, reference)
	if err != nil {
		return errCutoverTarget
	}
	for name, object := range expected {
		if actual[name] != object {
			return errCutoverTarget
		}
	}
	for name, object := range actual {
		if _, known := expected[name]; !known && object.Kind == "trigger" {
			return errCutoverTarget
		}
	}
	rows, err := conn.QueryContext(ctx, "SELECT version,checksum FROM schema_migrations ORDER BY version LIMIT ?", len(migrations)+1)
	if err != nil {
		return errCutoverTarget
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var version int
		var checksum string
		if i >= len(migrations) || rows.Scan(&version, &checksum) != nil || version != migrations[i].version || checksum != migrations[i].checksum {
			return errCutoverTarget
		}
		i++
	}
	if rows.Err() != nil || i != len(migrations) {
		return errCutoverTarget
	}
	return ctx.Err()
}

// Close always closes SQLite before releasing the ordinary Core owner lock.
func (t *cutoverTarget) Close() error {
	if t == nil {
		return nil
	}
	var dbErr, fileErr error
	if t.db != nil {
		dbErr = t.db.Close()
		t.db = nil
	}
	if t.files != nil {
		fileErr = t.files.close()
		t.files = nil
	}
	return errors.Join(dbErr, fileErr)
}
