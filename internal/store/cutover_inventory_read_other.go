//go:build !windows

package store

import "os"

func openCutoverInventoryFile(path string, maxBytes int64) (*os.File, func(), error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, nil, cutoverReadError()
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, cutoverReadError()
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		file.Close()
		return nil, nil, cutoverReadError()
	}
	return file, func() {}, nil
}
