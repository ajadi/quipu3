//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func tryLockFile(file *os.File) (bool, error) {
	return tryWindowsOwnerLock(file, windows.LOCKFILE_EXCLUSIVE_LOCK)
}

func trySharedLockFile(file *os.File) (bool, error) {
	return tryWindowsOwnerLock(file, 0)
}

func tryWindowsOwnerLock(file *os.File, flags uint32) (bool, error) {
	var overlapped windows.Overlapped
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

func unlockFile(file *os.File) error {
	var overlapped windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
}

func ownerFileID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var info struct {
		Volume uint64
		ID     [16]byte
	}
	if err = windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileIdInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return "", err
	}
	if info.ID == [16]byte{} {
		return "", fmt.Errorf("store filesystem did not supply a stable file ID")
	}
	return fmt.Sprintf("%x-%x", info.Volume, info.ID), nil
}
