package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	sqlite3 "github.com/mattn/go-sqlite3"
)

var errErasureBasisMutationUnsupported = errors.New("native erasure mutation observation unavailable")
var errErasureBasisMutationBudget = errors.New("native erasure mutation observation budget exceeded")

// Implemented by the reviewed pinned-driver sparse preupdate extension. The
// upstream prefix API copies unrelated bodies before assigning destinations.
type erasureBasisSparsePreupdate interface {
	OldColumns([]int, int) ([]any, error)
	NewColumns([]int, int) ([]any, error)
}

type erasureBasisMutation struct {
	Family, OldKey, NewKey string
	Operation              int
}

// Exactly one slot is owned by the native connection adapter. It must survive
// transaction owners and must not be shared across physical connections. The
// driver retains its callback handle until connection close: the dispatcher
// retains this slot, never a transaction or its metadata buffer. The adapter
// exclusively owns the preupdate hook; no other hook may replace it.
// This helper does not activate catalog enrollment or commit authorization.
type erasureBasisMutationSlot struct {
	mu         sync.Mutex // serialize initial binding and observer admission
	connection *sqlite3.SQLiteConn
	active     atomic.Pointer[erasureBasisMutationObserver]
}

func (slot *erasureBasisMutationSlot) observe(d sqlite3.SQLitePreUpdateData) {
	if owner := slot.active.Load(); owner != nil {
		if d.Conn != slot.connection {
			owner.err = errErasureBasisMutationUnsupported
			return
		}
		owner.observe(d)
	}
}

type erasureBasisMutationObserver struct {
	slot              *erasureBasisMutationSlot
	ctx               context.Context
	positions         map[string][]int
	owners            map[string]string
	derived           map[string]bool
	rows              []erasureBasisMutation
	maxRows, maxBytes int
	bytes             int
	err               error
	guardProjection   bool
	catalogInsert     string // one-shot direct INSERT permit held by publication owner
}

// This owner is inert until attached to a dedicated native transaction. The
// caller supplies its admitted metadata budget; exhaustion refuses commit,
// never drops identities. Only the compiled canonical registry supplies keys.
// No callback SQL is executed. The caller MUST finish/rollback the transaction
// before Close and MUST inspect Err before publication and commit.
func newErasureBasisMutationObserver(ctx context.Context, slot *erasureBasisMutationSlot, conn *sqlite3.SQLiteConn, maxRows, maxBytes int) (*erasureBasisMutationObserver, error) {
	if ctx == nil || slot == nil || conn == nil || maxRows <= 0 || maxBytes <= 0 {
		return nil, errErasureBasisMutationUnsupported
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	// Refuse overlap before native reads and never replace an active owner.
	if slot.active.Load() != nil || (slot.connection != nil && slot.connection != conn) {
		return nil, errErasureBasisMutationUnsupported
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, ok := any(&sqlite3.SQLitePreUpdateData{}).(erasureBasisSparsePreupdate); !ok {
		return nil, errErasureBasisMutationUnsupported
	}
	rows, err := conn.Query("SELECT sqlite_compileoption_used('ENABLE_PREUPDATE_HOOK')", nil)
	if err != nil {
		return nil, err
	}
	var values = make([]driver.Value, 1)
	err = rows.Next(values)
	closeErr := rows.Close()
	if err != nil || closeErr != nil || values[0] != int64(1) {
		return nil, errErasureBasisMutationUnsupported
	}
	registry, err := erasureBasisNativeRegistry(ctx)
	if err != nil {
		return nil, err
	}
	catalog, err := cutoverExpectedBaseCatalog(ctx, erasureBasisNativeSchema)
	if err != nil {
		return nil, err
	}
	// Migrations 085 and 086 append metadata without changing the native
	// primary key. Accept their exact compiled declarations on the live
	// connection. Unknown layouts still go through the original refusal.
	extended, err := cutoverExpectedBaseCatalog(ctx, 86)
	if err != nil {
		return nil, err
	}
	layouts, err := conn.Query("SELECT name,sql FROM main.sqlite_schema WHERE type='table' AND name IN ('intake_outbox','client_grants') AND length(CAST(sql AS BLOB))<=65536", nil)
	if err != nil {
		return nil, err
	}
	for {
		row := make([]driver.Value, 2)
		err = layouts.Next(row)
		if err == io.EOF {
			break
		}
		if err != nil {
			layouts.Close()
			return nil, err
		}
		name, _ := row[0].(string)
		ddl, _ := row[1].(string)
		if known := extended[name]; known.Kind == "table" && known.SQL == ddl {
			catalog[name] = known
		}
	}
	if err = layouts.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	o := &erasureBasisMutationObserver{slot: slot, ctx: ctx, positions: make(map[string][]int), derived: make(map[string]bool), maxRows: maxRows, maxBytes: maxBytes}
	for family, object := range catalog {
		if object.Kind != "table" {
			continue
		}
		keys, included := registry[family]
		if !included {
			o.derived[family] = true
			continue
		}
		if _, err = db.ExecContext(ctx, object.SQL); err != nil {
			return nil, err
		}
		r, queryErr := db.QueryContext(ctx, "SELECT cid,name FROM pragma_table_info(?) ORDER BY cid LIMIT 1025", family)
		if queryErr != nil {
			return nil, queryErr
		}
		indices := make(map[string]int)
		for r.Next() {
			var cid int
			var name string
			if err = r.Scan(&cid, &name); err != nil || cid < 0 || cid >= 1024 {
				r.Close()
				return nil, errErasureBasisMutationUnsupported
			}
			indices[name] = cid
		}
		err = r.Err()
		r.Close()
		if err != nil {
			return nil, err
		}
		var positions []int
		for _, key := range keys {
			position, found := indices[key.name]
			if !found {
				return nil, errErasureBasisMutationUnsupported
			}
			positions = append(positions, position)
		}
		// Precompile against the actual connection before installing the hook.
		// Missing tables cannot generate callbacks; changed PK/layouts refuse.
		native, nativeErr := conn.Query("SELECT cid,name,type,pk FROM pragma_table_info(?) ORDER BY cid LIMIT 1025", []driver.Value{family})
		if nativeErr != nil {
			return nil, nativeErr
		}
		seenKeys := 0
		nativeColumns := 0
		for {
			row := make([]driver.Value, 4)
			nativeErr = native.Next(row)
			if nativeErr == io.EOF {
				break
			}
			if nativeErr != nil {
				native.Close()
				return nil, nativeErr
			}
			nativeColumns++
			cid, cidOK := row[0].(int64)
			name, nameOK := row[1].(string)
			pk, pkOK := row[3].(int64)
			expectedCID, declared := indices[name]
			if !cidOK || !nameOK || !pkOK || !declared || cid < 0 || cid >= 1024 || expectedCID != int(cid) {
				native.Close()
				return nil, errErasureBasisMutationUnsupported
			}
			if pk > 0 {
				if pk > int64(len(keys)) || keys[pk-1].name != name || keys[pk-1].kind != row[2] {
					native.Close()
					return nil, errErasureBasisMutationUnsupported
				}
				seenKeys++
			}
		}
		if nativeErr = native.Close(); nativeErr != nil {
			return nil, nativeErr
		}
		if nativeColumns != 0 && seenKeys != len(keys) {
			return nil, errErasureBasisMutationUnsupported
		}
		o.positions[family] = positions // No declared PK remains unsupported.
	}
	if err = o.prepareIssuanceExclusions(conn); err != nil {
		return nil, err
	}
	if err = o.prepareProjectionRoutes(conn); err != nil {
		return nil, err
	}
	if err = o.prepareGuardProjectionRoutes(conn); err != nil {
		return nil, err
	}
	if err = o.prepareCPScopeProjectionRoutes(conn); err != nil {
		return nil, err
	}
	if slot.connection == nil {
		slot.connection = conn
		conn.RegisterPreUpdateHook(slot.observe)
	}
	if !slot.active.CompareAndSwap(nil, o) {
		return nil, errErasureBasisMutationUnsupported
	}
	return o, nil
}

// The three schema-065 issuance tables are original authority, not recursive
// discovery facts (erasure-issuance-v1). Their seal/native receipt constraints
// remain mandatory. Only these compiled, exact layouts may bypass key capture;
// an unknown table remains unsupported. No enrollment capability is granted.
func (o *erasureBasisMutationObserver) prepareIssuanceExclusions(conn *sqlite3.SQLiteConn) error {
	catalog, err := cutoverExpectedBaseCatalog(o.ctx, 65)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	tables := []string{"erasure_issuances", "erasure_issuance_components", "erasure_issuance_chunks"}
	present := 0
	for _, table := range tables {
		object, ok := catalog[table]
		if !ok || object.Kind != "table" {
			return errErasureBasisMutationUnsupported
		}
		if _, err = db.ExecContext(o.ctx, object.SQL); err != nil {
			return err
		}
		expected, err := db.QueryContext(o.ctx, "SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?,'main') ORDER BY cid LIMIT 1025", table)
		if err != nil {
			return err
		}
		var layout [][]driver.Value
		for expected.Next() {
			var cid, notnull, pk, hidden int64
			var name, kind string
			var def any
			if err = expected.Scan(&cid, &name, &kind, &notnull, &def, &pk, &hidden); err != nil {
				expected.Close()
				return err
			}
			layout = append(layout, []driver.Value{cid, name, kind, notnull, def, pk, hidden})
		}
		err = expected.Err()
		expected.Close()
		if err != nil {
			return err
		}
		if len(layout) == 0 || len(layout) > 1024 {
			return errErasureBasisMutationUnsupported
		}
		actual, err := conn.Query("SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?,'main') ORDER BY cid LIMIT 1025", []driver.Value{table})
		if err != nil {
			return err
		}
		count := 0
		for {
			row := make([]driver.Value, 7)
			err = actual.Next(row)
			if err == io.EOF {
				break
			}
			if err != nil {
				actual.Close()
				return err
			}
			if count >= len(layout) || !slices.Equal(row, layout[count]) {
				actual.Close()
				return errErasureBasisMutationUnsupported
			}
			count++
		}
		if err = actual.Close(); err != nil {
			return err
		}
		if count == 0 {
			continue
		} // Old schema fixtures cannot emit these writes.
		if count != len(layout) {
			return errErasureBasisMutationUnsupported
		}
		// A view or a non-STRICT replacement is not the compiled native table.
		kindRows, err := conn.Query("SELECT type,strict FROM pragma_table_list WHERE schema='main' AND name=? LIMIT 2", []driver.Value{table})
		if err != nil {
			return err
		}
		row := make([]driver.Value, 2)
		err = kindRows.Next(row)
		if err != nil || row[0] != "table" || row[1] != int64(1) {
			kindRows.Close()
			return errErasureBasisMutationUnsupported
		}
		if err = kindRows.Next(make([]driver.Value, 2)); err != io.EOF {
			kindRows.Close()
			return errErasureBasisMutationUnsupported
		}
		if err = kindRows.Close(); err != nil {
			return err
		}
		present++
	}
	// Migration 065 creates all three atomically; partial installation refuses.
	if present != 0 && present != len(tables) {
		return errErasureBasisMutationUnsupported
	}
	if err = o.ctx.Err(); err != nil {
		return err
	}
	if present == len(tables) {
		for _, table := range tables {
			o.derived[table] = true
		}
	}
	return nil
}
func (o *erasureBasisMutationObserver) observe(d sqlite3.SQLitePreUpdateData) {
	if o.err != nil {
		return
	}
	if err := o.ctx.Err(); err != nil {
		o.err = err
		return
	}
	// Excluded derived tables have separate mandatory integrity proof.
	// Unknown catalog/attached native namespaces
	// are not silently treated as irrelevant.
	if d.DatabaseName != "main" {
		o.err = errErasureBasisMutationUnsupported
		return
	}
	if o.catalogInsert != "" && d.Op == sqlite3.SQLITE_INSERT && d.TableName == o.catalogInsert {
		depth, ok := any(&d).(interface{ Depth() int })
		if ok && depth.Depth() == 0 {
			o.catalogInsert = ""
			return
		}
	}
	if o.derived[d.TableName] {
		return
	}
	indices, ok := o.positions[d.TableName]
	if !ok || len(indices) == 0 {
		o.err = fmt.Errorf("%w: %s", errErasureBasisMutationUnsupported, d.TableName)
		return
	}
	if len(o.rows) >= o.maxRows {
		o.err = errErasureBasisMutationBudget
		return
	}
	sparse, ok := any(&d).(erasureBasisSparsePreupdate)
	if !ok {
		o.err = errErasureBasisMutationUnsupported
		return
	}
	family := d.TableName
	if owner, mapped := o.owners[family]; mapped {
		family = owner
	}
	m := erasureBasisMutation{Family: family, Operation: d.Op}
	read := func(old bool) (string, error) {
		var parts []any
		var err error
		if old {
			parts, err = sparse.OldColumns(indices, erasureBasisNativeKeyBytes)
		} else {
			parts, err = sparse.NewColumns(indices, erasureBasisNativeKeyBytes)
		}
		if err != nil {
			return "", err
		}
		if erasureBasisGuardOwnerTable(d.TableName) {
			if len(parts) != 1 {
				return "", errErasureBasisMutationUnsupported
			}
			if _, ok := parts[0].(string); !ok {
				return "", errErasureBasisMutationUnsupported
			}
		}
		for i, part := range parts {
			if b, ok := part.([]byte); ok {
				parts[i] = string(b)
			}
		}
		return encodeErasureBasisNativeKey(o.ctx, family, parts)
	}
	var err error
	switch d.Op {
	case sqlite3.SQLITE_INSERT:
		m.NewKey, err = read(false)
	case sqlite3.SQLITE_DELETE:
		m.OldKey, err = read(true)
	case sqlite3.SQLITE_UPDATE:
		m.OldKey, err = read(true)
		if err == nil {
			m.NewKey, err = read(false)
		}
	default:
		err = errErasureBasisMutationUnsupported
	}
	if err != nil {
		o.err = err
		return
	}
	n := len(m.Family) + len(m.OldKey) + len(m.NewKey)
	if n > o.maxBytes-o.bytes {
		o.err = errErasureBasisMutationBudget
		return
	}
	o.bytes += n
	o.rows = append(o.rows, m)
}

func (o *erasureBasisMutationObserver) Err() error { return o.err }
func (o *erasureBasisMutationObserver) Mutations() ([]erasureBasisMutation, error) {
	if o.err != nil {
		return nil, o.err
	}
	return append([]erasureBasisMutation(nil), o.rows...), nil
}

// Close discards tentative observations, including transaction rollback. SQL
// savepoint/statement rollback needs a publication-owner protocol; this helper
// deliberately offers no unchecked truncation/reset API that can hide writes.
func (o *erasureBasisMutationObserver) Close() {
	// A repeated Close by an earlier owner must not detach its successor.
	// Refuse detachment while SQLite still owns a transaction: an early Close
	// must poison admission instead of creating an unobserved write window.
	// The caller serializes this with SQL on the reserved connection.
	if o.slot.active.Load() == o && !o.slot.connection.AutoCommit() {
		o.err = errErasureBasisMutationUnsupported
		return
	}
	o.slot.active.CompareAndSwap(o, nil)
	o.rows = nil
	o.positions = nil
}
