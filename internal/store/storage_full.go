package store

import (
	"errors"
	"syscall"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/mattn/go-sqlite3"
)

// soloStorageBackpressure gives filesystem or SQLite exhaustion its public
// meaning (solo-operations-v1: exhaustion leaves coverage incomplete with
// backpressure), retryable once space is freed, instead of a generic storage
// failure. An already typed error is kept; the cause stays in the chain.
func soloStorageBackpressure(err error) error {
	var typed *domain.Error
	if err == nil || errors.As(err, &typed) || !soloStorageFull(err) {
		return err
	}
	return errors.Join(domain.Fail("backpressure", "storage is full"), err)
}

func soloStorageFull(err error) bool {
	var full sqlite3.Error
	if errors.As(err, &full) && (full.Code == sqlite3.ErrFull || soloStorageFullErrno(full.SystemErrno)) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && soloStorageFullErrno(errno)
}
