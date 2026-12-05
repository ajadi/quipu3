//go:build !windows

package store

import "syscall"

func soloStorageFullErrno(errno syscall.Errno) bool {
	return errno == syscall.ENOSPC || errno == syscall.EDQUOT
}
