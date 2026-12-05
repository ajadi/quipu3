//go:build linux && amd64

package store

import (
	"bytes"
	"context"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func (s cutoverLocalAuthoritySource) WithCurrent(ctx context.Context, use func(string, cutoverAuthorityPolicy) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Effective privilege alone must not impersonate the invoking OS owner.
	if os.Getuid() != 0 || os.Geteuid() != 0 || use == nil {
		return errCutoverAuthority
	}
	root, err := cutoverFenceOpenParent(s.root)
	if err != nil {
		return errCutoverAuthority
	}
	defer root.Close()
	rootInfo, err := root.Stat()
	if err != nil {
		return errCutoverAuthority
	}
	open := func(name string, limit int64) (*os.File, os.FileInfo, error) {
		fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOATIME | unix.O_NONBLOCK,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if err != nil {
			return nil, nil, errCutoverAuthority
		}
		file := os.NewFile(uintptr(fd), name)
		_, checkErr := cutoverJournalPrivateFile(file, limit)
		info, statErr := file.Stat()
		if checkErr != nil || statErr != nil {
			file.Close()
			return nil, nil, errCutoverAuthority
		}
		return file, info, nil
	}
	lock, lockInfo, err := open("authority.lock", 0)
	if err != nil {
		return errCutoverAuthority
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil {
		return errCutoverAuthority
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	file, fileInfo, err := open("policy.json", cutoverAuthorityMaxBytes)
	if err != nil {
		return errCutoverAuthority
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, cutoverAuthorityMaxBytes+1))
	if err != nil || len(raw) != int(fileInfo.Size()) {
		return errCutoverAuthority
	}
	policy, err := decodeCutoverAuthorityPolicy(raw)
	if err != nil {
		return errCutoverAuthority
	}
	// Reload and verify namespace and exact bytes under the fixed lock. This
	// detects replacement/drift; it does not claim to fence malicious uid-0 admins.
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		currentRoot, err := cutoverFenceOpenParent(s.root)
		if err != nil {
			return errCutoverAuthority
		}
		currentInfo, err := currentRoot.Stat()
		currentRoot.Close()
		if err != nil || !os.SameFile(rootInfo, currentInfo) {
			return errCutoverAuthority
		}
		for _, candidate := range []struct {
			name  string
			info  os.FileInfo
			limit int64
		}{
			{"authority.lock", lockInfo, 0}, {"policy.json", fileInfo, cutoverAuthorityMaxBytes},
		} {
			current, info, err := open(candidate.name, candidate.limit)
			if err != nil {
				return errCutoverAuthority
			}
			before, beforeOK := candidate.info.Sys().(*syscall.Stat_t)
			after, afterOK := info.Sys().(*syscall.Stat_t)
			valid := os.SameFile(candidate.info, info) && info.Size() == candidate.info.Size() && info.ModTime().Equal(candidate.info.ModTime()) && info.Mode() == candidate.info.Mode()
			valid = valid && beforeOK && afterOK && before.Gid == after.Gid && before.Ctim == after.Ctim
			if candidate.name == "policy.json" {
				latest, err := io.ReadAll(io.LimitReader(current, cutoverAuthorityMaxBytes+1))
				valid = valid && err == nil && bytes.Equal(latest, raw)
			}
			current.Close()
			if !valid {
				return errCutoverAuthority
			}
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	if err = use("unix:uid:0", policy); err != nil {
		return err
	}
	return check()
}
