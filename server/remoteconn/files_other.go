//go:build !windows

package remoteconn

import (
	"os"
	"path/filepath"
)

func openPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}
func privateFile(path string) error {
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
		return failure("E_CONFIG_NOT_PRIVATE")
	}
	return nil
}
func privateHeld(f *os.File) error {
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
		return failure("E_CONFIG_NOT_PRIVATE")
	}
	return nil
}
func replaceFile(path, tmp string, existing bool) error {
	if !existing {
		return os.Link(tmp, path)
	}
	return os.Rename(tmp, path)
}
func noLinks(path string) error {
	for {
		if i, e := os.Lstat(path); e == nil && i.Mode()&os.ModeSymlink != 0 {
			return failure("E_REPARSE_PATH")
		}
		p := filepath.Dir(path)
		if p == path {
			break
		}
		path = p
	}
	return nil
}
