package store

import (
	"sync"

	"github.com/mattn/go-sqlite3"
)

// soloIntegrityPurpose limits what an integrity operation's own connection may
// prepare. It is an authorizer rule, checked before the unchanged basis rules;
// query_only is never relied on as the boundary. Only the operation constructs
// the two values below, and pool connections never carry one.
type soloIntegrityPurpose struct {
	zero bool
}

var (
	soloIntegrityPurposeRead = &soloIntegrityPurpose{}
	soloIntegrityPurposeZero = &soloIntegrityPurpose{zero: true}
)

// Introspection pragmas whose argument names an object rather than setting a
// value. Every other permitted pragma is permitted only in its read form.
var soloIntegrityIntrospectionPragmas = map[string]bool{
	"table_info": true, "table_xinfo": true, "table_list": true, "index_list": true, "index_info": true,
	"index_xinfo": true, "foreign_key_list": true, "foreign_key_check": true, "integrity_check": true, "quick_check": true,
}

var soloIntegrityReadPragmas = map[string]bool{
	"schema_version": true, "user_version": true, "application_id": true, "page_size": true, "page_count": true,
	"freelist_count": true, "data_version": true, "query_only": true, "journal_mode": true, "encoding": true,
	"foreign_keys": true, "max_page_count": true, "cache_size": true, "temp_store": true, "trusted_schema": true,
}

func (p *soloIntegrityPurpose) permits(op int, arg1, arg2 string, boundary bool) bool {
	switch op {
	case sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE:
		return true
	case sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT:
		return boundary
	case sqlite3.SQLITE_PRAGMA:
		if arg1 == "query_only" && boundary {
			return true
		}
		return soloIntegrityIntrospectionPragmas[arg1] || arg2 == "" && soloIntegrityReadPragmas[arg1]
	case sqlite3.SQLITE_UPDATE:
		return p.zero && arg1 == "sqlite_dbpage"
	}
	return false
}

// leaseCloseGuard keeps a connection's native handle open while a backup uses
// it. A close requested meanwhile, including database/sql's discard of a bad
// connection, is recorded and performed by the owner after Finish.
type leaseCloseGuard struct {
	mu      sync.Mutex
	held    bool
	pending bool
	closed  bool
}

func (c *leaseSQLiteConn) Close() error {
	if c == nil || c.SQLiteConn == nil {
		return nil
	}
	g := &c.closeGuard
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	if g.held {
		g.pending = true
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	return c.SQLiteConn.Close()
}

// holdClose registers a backup user. It fails if the connection is already
// closed, so a backup never starts on a released native handle.
func (c *leaseSQLiteConn) holdClose() bool {
	g := &c.closeGuard
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held || g.closed || g.pending {
		return false
	}
	g.held = true
	return true
}

// releaseClose ends the registration after Finish. If a close was requested
// meanwhile, it performs that single physical close now.
func (c *leaseSQLiteConn) releaseClose() (closed bool, err error) {
	g := &c.closeGuard
	g.mu.Lock()
	pending := g.pending
	g.held, g.pending = false, false
	if pending {
		g.closed = true
	}
	g.mu.Unlock()
	if pending {
		return true, c.SQLiteConn.Close()
	}
	return false, nil
}

// setPurpose is called only by the operation that opened this connection,
// between units with no statement or transaction open.
func (c *leaseSQLiteConn) setPurpose(p *soloIntegrityPurpose) {
	c.purpose.Store(p)
}

// closeRequested reports a close already performed or deferred. Such a
// connection is never valid again, and its native handle may be gone.
func (c *leaseSQLiteConn) closeRequested() bool {
	g := &c.closeGuard
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed || g.pending
}
