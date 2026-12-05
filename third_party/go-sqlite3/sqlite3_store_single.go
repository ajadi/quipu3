//go:build cgo

package sqlite3

/*
#ifndef USE_LIBSQLITE3
#include "sqlite3-binding.h"
#else
#include <sqlite3.h>
#endif
*/
import "C"

import (
	"context"
	"database/sql/driver"
	"errors"
)

// SQLITE_RECURSIVE is the pinned native authorizer action for recursive queries.
const SQLITE_RECURSIVE = C.SQLITE_RECURSIVE

// PrepareSingleContext exposes the pinned native parser's tail decision. It
// never executes sqlite3_step, never tokenizes SQL, and never accepts an empty
// or multi-statement program. Store's authorizer remains in force at prepare.
func (c *SQLiteConn) PrepareSingleContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c == nil || ctx == nil {
		return nil, errors.New("single native statement requires context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stmt, err := c.prepare(ctx, query)
	if err != nil {
		return nil, err
	}
	native, ok := stmt.(*SQLiteStmt)
	if !ok || native == nil || native.s == nil || native.t != "" {
		err := errors.New("store requires exactly one native statement")
		if stmt != nil {
			err = errors.Join(err, stmt.Close())
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, stmt.Close())
	}
	return stmt, nil
}
