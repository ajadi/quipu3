//go:build !windows

package store

import "os"

func secureSnapshotDirectory(path string) error { return os.Chmod(path, 0700) }

func secureSnapshotFile(path string) error { return os.Chmod(path, 0600) }

// SecureSoloRestoredStore gives a restored store file the local-owner file
// rule a served store must pass (VerifyLocalOwner).
func SecureSoloRestoredStore(path string) error { return os.Chmod(path, 0600) }
