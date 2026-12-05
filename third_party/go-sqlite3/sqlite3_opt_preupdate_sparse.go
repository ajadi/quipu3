// Sparse native-key capture extension for the pinned Quipu driver.
//go:build cgo && sqlite_preupdate_hook

package sqlite3

/*
#cgo CFLAGS: -DSQLITE_ENABLE_PREUPDATE_HOOK
#ifndef USE_LIBSQLITE3
#include "sqlite3-binding.h"
#else
#include <sqlite3.h>
#endif
*/
import "C"

import (
	"errors"
	"unsafe"
)

// OldColumns copies only selected INTEGER/TEXT identity columns. Limits are
// checked before copying any text; unrelated body columns are never fetched.
// Call only within RegisterPreUpdateHook's callback, on its connection. Returned
// values are owned Go copies. The method executes no SQL and cannot establish
// transaction survival, authorization, or callback lifetime for its caller.
func (d *SQLitePreUpdateData) OldColumns(columns []int, maxBytes int) ([]any, error) {
	if d == nil {
		return nil, errors.New("invalid preupdate data")
	}
	if d.Op == SQLITE_INSERT {
		return nil, errors.New("no old row for INSERT")
	}
	return d.identityColumns(columns, maxBytes, false)
}

// NewColumns has the same bounded identity-only contract as OldColumns.
func (d *SQLitePreUpdateData) NewColumns(columns []int, maxBytes int) ([]any, error) {
	if d == nil {
		return nil, errors.New("invalid preupdate data")
	}
	if d.Op == SQLITE_DELETE {
		return nil, errors.New("no new row for DELETE")
	}
	return d.identityColumns(columns, maxBytes, true)
}

func (d *SQLitePreUpdateData) identityColumns(columns []int, maxBytes int, next bool) ([]any, error) {
	if d == nil || d.Conn == nil || d.Conn.db == nil ||
		(d.Op != SQLITE_INSERT && d.Op != SQLITE_UPDATE && d.Op != SQLITE_DELETE) {
		return nil, errors.New("invalid preupdate data")
	}
	if len(columns) == 0 || len(columns) > 64 || maxBytes <= 0 {
		return nil, errors.New("invalid identity bounds")
	}
	seen := make(map[int]bool, len(columns))
	for _, column := range columns {
		if column < 0 || column >= d.Count() || seen[column] {
			return nil, errors.New("invalid identity column")
		}
		seen[column] = true
	}
	out := make([]any, len(columns))
	remaining := maxBytes
	for i, column := range columns {
		var value *C.sqlite3_value
		var rc C.int
		if next {
			rc = C.sqlite3_preupdate_new(d.Conn.db, C.int(column), &value)
		} else {
			rc = C.sqlite3_preupdate_old(d.Conn.db, C.int(column), &value)
		}
		if rc != C.SQLITE_OK {
			return nil, Error{Code: ErrNo(rc)}
		}
		if value == nil {
			return nil, errors.New("missing identity value")
		}
		switch C.sqlite3_value_type(value) {
		case C.SQLITE_INTEGER:
			if remaining < 8 {
				return nil, errors.New("identity byte limit")
			}
			remaining -= 8
			out[i] = int64(C.sqlite3_value_int64(value))
		case C.SQLITE_TEXT:
			n := int(C.sqlite3_value_bytes(value))
			if n < 0 || n > remaining {
				return nil, errors.New("identity byte limit")
			}
			remaining -= n
			text := C.sqlite3_value_text(value)
			if text == nil {
				return nil, errors.New("missing identity text")
			}
			out[i] = string(C.GoBytes(unsafe.Pointer(text), C.int(n)))
		default:
			return nil, errors.New("identity must be INTEGER or TEXT")
		}
	}
	return out, nil
}
