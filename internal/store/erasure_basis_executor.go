package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"time"

	"github.com/mattn/go-sqlite3"
)

// Return interfaces deliberately require an explicit sql.Tx wrapper: Go does
// not covariantly convert *sql.Row or *sql.Rows to these return types.
type erasureBasisScanner interface{ Scan(...any) error }
type erasureBasisRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close() error
}
type erasureBasisReader interface {
	QueryRowContext(context.Context, string, ...any) erasureBasisScanner
	QueryContext(context.Context, string, ...any) (erasureBasisRows, error)
}
type erasureBasisExecutor interface {
	erasureBasisReader
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type erasureBasisSQLTx struct{ tx *sql.Tx }

func wrapErasureBasisSQLTx(tx *sql.Tx) (erasureBasisExecutor, error) {
	if tx == nil {
		return nil, errErasureBasisExecutor
	}
	return erasureBasisSQLTx{tx: tx}, nil
}
func (r erasureBasisSQLTx) QueryRowContext(ctx context.Context, q string, args ...any) erasureBasisScanner {
	return r.tx.QueryRowContext(ctx, q, args...)
}
func (r erasureBasisSQLTx) QueryContext(ctx context.Context, q string, args ...any) (erasureBasisRows, error) {
	return r.tx.QueryContext(ctx, q, args...)
}
func (r erasureBasisSQLTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return r.tx.ExecContext(ctx, q, args...)
}

var errErasureBasisExecutor = errors.New("invalid attached erasure basis executor")

// This adapter borrows the native transaction. It never begins, commits,
// rolls back, closes, or installs hooks. The connection owner serializes calls
// and invalidates the adapter before transaction completion. It must not be
// used from a SQLite callback: even native SQLite reentry there is unsafe.
// SQL is private compiled capture/publication SQL, not caller-provided input.
type erasureBasisNativeExecutor struct {
	conn  *sqlite3.SQLiteConn
	valid bool
}

func attachErasureBasisNativeExecutor(ctx context.Context, conn *sqlite3.SQLiteConn) (*erasureBasisNativeExecutor, error) {
	if ctx == nil {
		return nil, errErasureBasisExecutor
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if conn == nil || conn.AutoCommit() {
		return nil, errErasureBasisExecutor
	}
	return &erasureBasisNativeExecutor{conn: conn, valid: true}, nil
}

// Detach is an owner fence, not transaction completion. The owner must call
// it before COMMIT or ROLLBACK to prevent reuse in a later transaction on the
// same connection. AutoCommit is not a transaction identity and cannot detect
// a completed-and-restarted transaction.
func (r *erasureBasisNativeExecutor) Detach() { r.valid = false }
func (r *erasureBasisNativeExecutor) check(ctx context.Context) error {
	if ctx == nil {
		return errErasureBasisExecutor
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || !r.valid || r.conn == nil || r.conn.AutoCommit() {
		return errErasureBasisExecutor
	}
	return nil
}
func (r *erasureBasisNativeExecutor) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	named, err := erasureBasisNativeArguments(args)
	if err != nil {
		return nil, err
	}
	return r.conn.ExecContext(ctx, q, named)
}
func (r *erasureBasisNativeExecutor) QueryContext(ctx context.Context, q string, args ...any) (erasureBasisRows, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	named, err := erasureBasisNativeArguments(args)
	if err != nil {
		return nil, err
	}
	rows, err := r.conn.QueryContext(ctx, q, named)
	if err != nil {
		return nil, err
	}
	return &erasureBasisNativeRows{owner: r, ctx: ctx, rows: rows, values: make([]driver.Value, len(rows.Columns()))}, nil
}
func (r *erasureBasisNativeExecutor) QueryRowContext(ctx context.Context, q string, args ...any) erasureBasisScanner {
	rows, err := r.QueryContext(ctx, q, args...)
	return erasureBasisNativeRow{rows: rows, err: err}
}
func erasureBasisNativeArguments(args []any) ([]driver.NamedValue, error) {
	out := make([]driver.NamedValue, len(args))
	for i, arg := range args {
		name := ""
		if named, ok := arg.(sql.NamedArg); ok {
			name, arg = named.Name, named.Value
		}
		var value driver.Value
		var err error
		// Native SQLite understands time.Time; DefaultParameterConverter does not.
		if at, ok := arg.(time.Time); ok {
			value = at
		} else {
			value, err = driver.DefaultParameterConverter.ConvertValue(arg)
		}
		if err != nil {
			return nil, fmt.Errorf("native basis argument %d: %w", i+1, err)
		}
		out[i] = driver.NamedValue{Name: name, Ordinal: i + 1, Value: value}
	}
	return out, nil
}

type erasureBasisNativeRow struct {
	rows erasureBasisRows
	err  error
}

func (r erasureBasisNativeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer r.rows.Close()
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		return err
	}
	return r.rows.Close()
}

type erasureBasisNativeRows struct {
	owner         *erasureBasisNativeExecutor
	ctx           context.Context
	rows          driver.Rows
	values        []driver.Value
	err           error
	closed, ready bool
}

func (r *erasureBasisNativeRows) Next() bool {
	r.ready = false
	if r.closed {
		return false
	}
	if err := r.owner.check(r.ctx); err != nil {
		r.err = err
		r.Close()
		return false
	}
	if err := r.rows.Next(r.values); err != nil {
		if err != io.EOF {
			r.err = err
		}
		r.Close()
		return false
	}
	r.ready = true
	return true
}
func (r *erasureBasisNativeRows) Scan(dest ...any) error {
	if err := r.owner.check(r.ctx); err != nil {
		return err
	}
	if r.closed || !r.ready || len(dest) != len(r.values) {
		return errErasureBasisExecutor
	}
	for i, value := range r.values {
		if err := erasureBasisNativeScan(dest[i], value); err != nil {
			return fmt.Errorf("native basis column %d: %w", i, err)
		}
	}
	return nil
}
func (r *erasureBasisNativeRows) Err() error { return r.err }
func (r *erasureBasisNativeRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed, r.ready = true, false
	err := r.rows.Close()
	if r.err == nil {
		r.err = err
	}
	return err
}

// The private capture scan grammar uses primitive scalars, nullable Scanner
// implementations and pointers to these. Numeric parsing uses the original
// textual integer representation: int64 identities never pass through float64.
// Unknown destinations fail closed. Bytes are copied before Next/Close.
func erasureBasisNativeScan(dest any, src driver.Value) error {
	v := reflect.ValueOf(dest)
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return errErasureBasisExecutor
	}
	if scanner, ok := dest.(sql.Scanner); ok {
		if bytes, ok := src.([]byte); ok {
			src = append([]byte{}, bytes...)
		}
		return scanner.Scan(src)
	}
	v = v.Elem()
	if v.Kind() == reflect.Pointer {
		if src == nil {
			v.SetZero()
			return nil
		}
		v.Set(reflect.New(v.Type().Elem()))
		return erasureBasisNativeScan(v.Interface(), src)
	}
	if v.Kind() == reflect.Interface && v.NumMethod() == 0 {
		if src == nil {
			v.SetZero()
		} else if b, ok := src.([]byte); ok {
			v.Set(reflect.ValueOf(append([]byte{}, b...)))
		} else {
			v.Set(reflect.ValueOf(src))
		}
		return nil
	}
	if v.Type() == reflect.TypeOf(time.Time{}) {
		at, ok := src.(time.Time)
		if !ok {
			return errErasureBasisExecutor
		}
		v.Set(reflect.ValueOf(at))
		return nil
	}
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		if src == nil {
			v.SetZero()
			return nil
		}
		switch value := src.(type) {
		case []byte:
			v.SetBytes(append([]byte{}, value...))
		case string:
			v.SetBytes([]byte(value))
		default:
			return errErasureBasisExecutor
		}
		return nil
	}
	if src == nil {
		return errErasureBasisExecutor
	}
	if v.Kind() == reflect.Bool {
		value, err := driver.Bool.ConvertValue(src)
		if err != nil {
			return err
		}
		v.SetBool(value.(bool))
		return nil
	}
	var text string
	switch value := src.(type) {
	case string:
		text = value
	case []byte:
		text = string(value)
	case int64:
		text = strconv.FormatInt(value, 10)
	case float64:
		text = strconv.FormatFloat(value, 'g', -1, 64)
	case bool:
		text = strconv.FormatBool(value)
	default:
		return errErasureBasisExecutor
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(text)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		value, err := strconv.ParseInt(text, 10, v.Type().Bits())
		if err != nil {
			return err
		}
		v.SetInt(value)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		value, err := strconv.ParseUint(text, 10, v.Type().Bits())
		if err != nil {
			return err
		}
		v.SetUint(value)
	case reflect.Float32, reflect.Float64:
		value, err := strconv.ParseFloat(text, v.Type().Bits())
		if err != nil {
			return err
		}
		v.SetFloat(value)
	default:
		return errErasureBasisExecutor
	}
	return nil
}

var _ erasureBasisExecutor = (*erasureBasisNativeExecutor)(nil)
var _ erasureBasisExecutor = erasureBasisSQLTx{}
