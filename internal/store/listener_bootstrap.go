package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// InspectListenerBinding proves the Core and project before any writable open.
// An absent registration is recoverable only in the exact initial .11/current
// schema and data image; an unbound database without an external config isn't
// passed here. Detached WAL recovery keeps a refusal off the source files.
func InspectListenerBinding(ctx context.Context, path, coreID, projectID string) (bool, error) {
	if err := verifyLocalOwnerFiles(path); err != nil {
		return false, err
	}
	var registered bool
	check := func(uri string, allowUnregistered bool) error {
		db, e := sql.Open("sqlite3", uri)
		if e != nil {
			return e
		}
		defer db.Close()
		var got string
		if e = db.QueryRowContext(ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&got); e != nil || got != coreID {
			return domain.Invalid("listener database identity differs from the project binding")
		}
		if e = erasureRestoreAvailable(ctx, db); e != nil {
			return e
		}
		if e = db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM project_registry WHERE project_id=?)", projectID).Scan(&registered); e != nil {
			return e
		}
		if registered || !allowUnregistered {
			return nil
		}
		return pristineListener(ctx, uri, coreID)
	}
	standalone := sqliteReadOnlyURI(path) + "&immutable=1"
	for _, suffix := range []string{"-journal", "-wal"} {
		fi, e := os.Lstat(path + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return false, e
		}
		if !fi.Mode().IsRegular() {
			return false, domain.Invalid("listener database sidecar is not a regular file")
		}
		if fi.Size() == 0 {
			continue
		}
		// A positive checkpointed binding selects the normal owner route.
		// OpenLocalOwnedForBinding independently checks both IDs and the full
		// committed WAL under its leases before migrating or exposing a handle.
		if suffix == "-wal" && check(standalone, false) == nil && registered {
			return true, nil
		}
		root, e := LocalOwnerRoot()
		if e != nil {
			return false, e
		}
		registered = false
		e = withOwnerRecovery(ctx, path, root, func(uri string) error { return check(uri, true) })
		return registered, e
	}
	err := check(standalone, true)
	return registered, err
}

// Build the reference from the original migrations for the actual version and
// reserved Core ID. Compare all persistent tables, including SQLite shadow
// tables and seed rows. A new nonempty family automatically refuses recovery.
func pristineListener(ctx context.Context, uri, coreID string) error {
	registerVec.Do(vec.Auto)
	ref, err := sql.Open(leaseSQLiteDriverName, ":memory:")
	if err != nil {
		return err
	}
	defer ref.Close()
	conn, err := ref.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	source, err := sql.Open("sqlite3", uri)
	if err != nil {
		return err
	}
	defer source.Close()
	var version, application int
	if err = source.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if err = source.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	const windows11Schema = 84
	if application != ApplicationID || (version != windows11Schema && version != SchemaVersion) {
		return domain.Invalid("unsupported initial listener schema")
	}
	if _, err = applyMigrationRangeWithIdentity(ctx, conn, 0, version, migrations[:version], coreID); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, "ATTACH DATABASE ? AS existing", uri); err != nil {
		return err
	}
	var differs bool
	if err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT type,name,tbl_name,sql FROM main.sqlite_schema EXCEPT SELECT type,name,tbl_name,sql FROM existing.sqlite_schema)
		OR EXISTS(SELECT type,name,tbl_name,sql FROM existing.sqlite_schema EXCEPT SELECT type,name,tbl_name,sql FROM main.sqlite_schema)`).Scan(&differs); err != nil {
		return err
	}
	if differs {
		return domain.Invalid("unregistered listener schema differs from first install")
	}
	rows, err := conn.QueryContext(ctx, "SELECT name FROM pragma_table_list WHERE schema='main' AND type IN ('table','shadow') AND name<>'sqlite_schema' ORDER BY name")
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, name)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, name := range tables {
		quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
		var count, actual int
		if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM main."+quoted).Scan(&count); err != nil {
			return err
		}
		if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM existing."+quoted+" LIMIT ?)", count+1).Scan(&actual); err != nil {
			return err
		}
		if count != actual {
			return domain.Invalid("populated store cannot resume first registration")
		}
		if count == 0 {
			continue
		}
		var cols int
		if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_info(?,'main')", name).Scan(&cols); err != nil {
			return err
		}
		group := make([]string, cols)
		for i := range group {
			group[i] = strconv.Itoa(i + 1)
		}
		set := "SELECT *,count(*) FROM %s." + quoted + " GROUP BY " + strings.Join(group, ",")
		q := "SELECT EXISTS(" + fmt.Sprintf(set, "existing") + " EXCEPT " + fmt.Sprintf(set, "main") + ")"
		if err = conn.QueryRowContext(ctx, q).Scan(&differs); err != nil {
			return err
		}
		if differs {
			return domain.Invalid("unregistered listener content differs from first install")
		}
	}
	return nil
}

// ResumeListenerInitialProject holds both ownership leases from the final
// proof of a pristine legacy image, across any forward migration, through
// registration. No other caller can use this Store during that window.
func ResumeListenerInitialProject(ctx context.Context, path, coreID, projectID string) (err error) {
	if domain.ValidateID(coreID) != nil || domain.ValidateID(projectID) != nil {
		return domain.Invalid("initial project binding differs")
	}
	root, err := LocalOwnerRoot()
	if err != nil {
		return err
	}
	principal, err := LocalPrincipal()
	if err != nil {
		return err
	}
	verify := func(uri string) error {
		if e := verifyLocalOwnerFiles(path); e != nil {
			return e
		}
		return pristineListener(ctx, uri, coreID)
	}
	s, err := openWithOwnerLeases(ctx, path, false, root, principal, coreID, "", verify)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if err = s.VerifyLocalOwner(principal); err != nil {
		return err
	}
	return s.RegisterProject(ctx, projectID)
}
