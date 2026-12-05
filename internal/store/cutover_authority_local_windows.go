//go:build windows

package store

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"
)

func cutoverLocalAuthorityRoot() string {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(root, "Quipu", "cutover")
}

func (s cutoverLocalAuthoritySource) WithCurrent(ctx context.Context, use func(string, cutoverAuthorityPolicy) error) error {
	return cutoverWindowsWithCurrent(ctx, s.root, "", use)
}

// The production caller supplies no extra trusted SID. The private parameter is
// only a test harness trust anchor, so unelevated tests can exercise the same OS
// handles and lock protocol without claiming an administrator provisioned policy.
// Administrators update/revoke under an exclusive LockFileEx on the persistent
// authority.lock inode. Privileged content/namespace actors are trusted and
// quiescent outside that protocol. We neither create nor repair these files.
func cutoverWindowsWithCurrent(ctx context.Context, root, testTrustedSID string, use func(string, cutoverAuthorityPolicy) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if use == nil {
		return errCutoverAuthority
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	principal, err := cutoverWindowsPrincipal()
	if err != nil {
		return err
	}
	directory, err := cutoverWindowsOpenDirectory(root, testTrustedSID)
	if err != nil {
		return errCutoverAuthority
	}
	defer directory.close()
	lockMetadata, err := cutoverWindowsChild(directory.parent(), "authority.lock", false)
	if err != nil {
		return errCutoverAuthority
	}
	defer lockMetadata.Close()
	lockID, err := cutoverWindowsStat(lockMetadata, testTrustedSID, false, true)
	if err != nil || lockID.Size != 0 {
		return errCutoverAuthority
	}
	lock, err := cutoverWindowsReadHandle(directory.parent(), "authority.lock", lockMetadata)
	if err != nil {
		return errCutoverAuthority
	}
	defer lock.Close()
	var overlapped windows.Overlapped
	if windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped) != nil {
		return errCutoverAuthority
	}
	defer windows.UnlockFileEx(windows.Handle(lock.Fd()), 0, 1, 0, &overlapped)
	metadata, err := cutoverWindowsChild(directory.parent(), "policy.json", false)
	if err != nil {
		return errCutoverAuthority
	}
	defer metadata.Close()
	identity, err := cutoverWindowsStat(metadata, testTrustedSID, false, true)
	if err != nil || identity.Size > cutoverAuthorityMaxBytes {
		return errCutoverAuthority
	}
	file, err := cutoverWindowsReadHandle(directory.parent(), "policy.json", metadata)
	if err != nil {
		return errCutoverAuthority
	}
	defer file.Close()
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, cutoverAuthorityMaxBytes+1))
	if err != nil || int64(len(raw)) != identity.Size {
		return errCutoverAuthority
	}
	policy, err := decodeCutoverAuthorityPolicy(raw)
	if err != nil {
		return err
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := cutoverWindowsPrincipal()
		if err != nil || current != principal {
			return errCutoverAuthority
		}
		if directory.check() != nil {
			return errCutoverAuthority
		}
		for _, item := range []struct {
			name     string
			expected cutoverWindowsIdentity
		}{{"authority.lock", lockID}, {"policy.json", identity}} {
			current, err := cutoverWindowsChild(directory.parent(), item.name, false)
			if err != nil {
				return errCutoverAuthority
			}
			actual, err := cutoverWindowsStat(current, testTrustedSID, false, true)
			current.Close()
			if err != nil || actual != item.expected {
				return errCutoverAuthority
			}
		}
		latest, err := io.ReadAll(io.NewSectionReader(file, 0, cutoverAuthorityMaxBytes+1))
		if err != nil || !bytes.Equal(latest, raw) {
			return errCutoverAuthority
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	if err = use("windows:sid:"+principal, policy); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return check()
}
