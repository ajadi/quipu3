//go:build windows

package store

import "syscall"

// ERROR_HANDLE_DISK_FULL (39) and ERROR_DISK_FULL (112): Go file writes on
// Windows return these, not ENOSPC.
func soloStorageFullErrno(errno syscall.Errno) bool {
	return errno == 39 || errno == 112
}
