//go:build !windows

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func tryLockFile(file *os.File) (bool, error) {
	return tryUnixOwnerLock(file, unix.LOCK_EX)
}

func trySharedLockFile(file *os.File) (bool, error) {
	return tryUnixOwnerLock(file, unix.LOCK_SH)
}

func tryUnixOwnerLock(file *os.File, mode int) (bool, error) {
	err := unix.Flock(int(file.Fd()), mode|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

func unlockFile(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_UN) }

// The source witness is scoped to the physical file and its SQLite namespace.
func ownerFileID(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%x-%x", uint64(stat.Dev), uint64(stat.Ino)), nil
}
