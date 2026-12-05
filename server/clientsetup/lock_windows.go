//go:build windows

package clientsetup

import (
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/server/remoteconn"
	"golang.org/x/sys/windows"
)

func lockSetup(dir string) (func(), error) {
	path := filepath.Join(dir, "setup.lock")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err = remoteconn.PrivateWrite(path, nil); err != nil {
			return nil, fail("E_SETUP_LOCK_CREATE")
		}
	}
	b, err := remoteconn.SecureRead(path, 1)
	if err != nil || len(b) != 0 {
		return nil, fail("E_SETUP_LOCK_FILE")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return nil, fail("E_SETUP_LOCK_OPEN")
	}
	var overlapped windows.Overlapped
	if windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped) != nil {
		f.Close()
		return nil, fail("E_SETUP_BUSY")
	}
	return func() { _ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &overlapped); _ = f.Close() }, nil
}
