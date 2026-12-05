//go:build windows

package store

import "golang.org/x/sys/windows"

// A same-volume write-through move publishes the secured, closed SQLite file.
// Omitting REPLACE_EXISTING preserves a destination created by another writer.
func publishErasureJournal(staged, destination string) error {
	from, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}
