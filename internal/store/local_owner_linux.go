//go:build linux

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/ajadi/quipu3/internal/domain"
)

func localPrincipal() (string, error) {
	uid, euid := os.Getuid(), os.Geteuid()
	if uid != euid {
		return "", domain.Fail("not_available", "local owner refuses a setuid process")
	}
	if euid < 0 {
		return "", domain.Fail("not_available", "current OS principal is unavailable")
	}
	return "os-uid:" + strconv.Itoa(euid), nil
}

// verifyLocalOwnerFiles checks the store directory and the DB, -wal and -shm
// files: owned by this euid, not symlinks, one link per file, no group/other
// access to the directory and no group/other write to the files; every parent
// owned by root or this euid and not other-writable unless sticky; and a
// local volume, since SQLite WAL is unsafe on network and FUSE file systems.
func verifyLocalOwnerFiles(path string) error {
	euid, egid := uint32(os.Geteuid()), uint32(os.Getegid())
	dir := filepath.Dir(path)
	if err := localOwnerEntry(dir, euid, true); err != nil {
		return localOwnerMissing(dir, err)
	}
	// The store directory is not a link; its ancestors may be, so the parents
	// checked are those of the resolved directory, not the lexical path.
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return localOwnerRefusal(dir, "its parent directories cannot be resolved")
	}
	base := filepath.Base(path)
	for _, name := range []string{base, base + "-wal", base + "-shm"} {
		if err := localOwnerEntry(filepath.Join(resolved, name), euid, false); err != nil {
			if errors.Is(err, fs.ErrNotExist) && name != base {
				continue
			}
			return localOwnerMissing(path, err)
		}
	}
	for parent := filepath.Dir(resolved); ; parent = filepath.Dir(parent) {
		if err := localOwnerParent(parent, euid, egid); err != nil {
			return err
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	return localOwnerVolume(resolved)
}

// VerifyLocalPrivateFile checks one existing file that native code will load:
// a regular single-link file owned by root or this OS user that no other user
// can write, in a directory owned by root or this OS user that no group or
// other user can write (not even with the sticky bit, since a loader may
// resolve dependencies from it), below parents that pass the local-owner
// parent rule.
func VerifyLocalPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return localOwnerMissing(path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	euid := uint32(os.Geteuid())
	switch {
	case !ok:
		return localOwnerRefusal(path, "its ownership is unavailable")
	case !info.Mode().IsRegular():
		return localOwnerRefusal(path, "it is not a regular file")
	case st.Uid != 0 && st.Uid != euid:
		return localOwnerRefusal(path, "it belongs to another OS user")
	case st.Nlink != 1:
		return localOwnerRefusal(path, "it has more than one hard link")
	case info.Mode().Perm()&0o022 != 0:
		return localOwnerRefusal(path, "other users can write the file")
	}
	// Ancestors may be links; the directories checked are the resolved ones,
	// and the resolved directory must hold this very file.
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return localOwnerRefusal(path, "its parent directories cannot be resolved")
	}
	if same, err := os.Lstat(filepath.Join(dir, filepath.Base(path))); err != nil || !os.SameFile(info, same) {
		return localOwnerRefusal(path, "its resolved directory holds a different file")
	}
	if info, err = os.Lstat(dir); err != nil {
		return localOwnerRefusal(dir, "it cannot be inspected")
	}
	if st, ok = info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 && st.Uid != euid || info.Mode().Perm()&0o022 != 0 {
		return localOwnerRefusal(dir, "other users can create or replace files in it")
	}
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		if err := localOwnerParent(parent, euid, uint32(os.Getegid())); err != nil {
			return err
		}
		if filepath.Dir(parent) == parent {
			return nil
		}
	}
}

// EnsureLocalPrivateDir creates dir (and missing parents) private to this OS
// user, or checks that an existing one already is. A loose existing directory
// is refused, never tightened silently.
func EnsureLocalPrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return localOwnerRefusal(dir, "it cannot be created")
	}
	return localOwnerEntry(dir, uint32(os.Geteuid()), true)
}

// VerifyLocalExecutable checks a helper binary the server will run: a regular
// single-link file owned by root or this OS user that no other user can
// write, in parents that pass the local-owner parent rule.
func VerifyLocalExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return localOwnerMissing(path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	euid := uint32(os.Geteuid())
	switch {
	case !ok:
		return localOwnerRefusal(path, "its ownership is unavailable")
	case !info.Mode().IsRegular():
		return localOwnerRefusal(path, "it is not a regular file")
	case st.Uid != 0 && st.Uid != euid:
		return localOwnerRefusal(path, "it belongs to another OS user")
	case st.Nlink != 1:
		return localOwnerRefusal(path, "it has more than one hard link")
	case info.Mode().Perm()&0o022 != 0:
		return localOwnerRefusal(path, "other users can write the file")
	case info.Mode().Perm()&0o100 == 0:
		return localOwnerRefusal(path, "it is not executable")
	}
	resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return localOwnerRefusal(path, "its parent directories cannot be resolved")
	}
	for parent := resolved; ; parent = filepath.Dir(parent) {
		if err := localOwnerParent(parent, euid, uint32(os.Getegid())); err != nil {
			return err
		}
		if filepath.Dir(parent) == parent {
			return nil
		}
	}
}

func localOwnerMissing(name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return localOwnerRefusal(name, "it does not exist")
	}
	return err
}

func localOwnerEntry(name string, euid uint32, directory bool) error {
	info, err := os.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return localOwnerRefusal(name, "it cannot be inspected")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return localOwnerRefusal(name, "its ownership is unavailable")
	case info.Mode()&fs.ModeSymlink != 0:
		return localOwnerRefusal(name, "it is a symbolic link")
	case st.Uid != euid:
		return localOwnerRefusal(name, "it belongs to another OS user")
	case directory && !info.IsDir():
		return localOwnerRefusal(name, "it is not a directory")
	case directory && info.Mode().Perm()&0o077 != 0:
		return localOwnerRefusal(name, "other users can access the directory")
	case !directory && !info.Mode().IsRegular():
		return localOwnerRefusal(name, "it is not a regular file")
	case !directory && st.Nlink != 1:
		return localOwnerRefusal(name, "it has more than one hard link")
	case !directory && info.Mode().Perm()&0o022 != 0:
		return localOwnerRefusal(name, "other users can write the file")
	}
	return nil
}

func localOwnerParent(name string, euid, egid uint32) error {
	info, err := os.Lstat(name)
	if err != nil {
		return localOwnerRefusal(name, "a parent directory cannot be inspected")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	sticky := info.Mode()&fs.ModeSticky != 0
	switch {
	case !ok:
		return localOwnerRefusal(name, "a parent directory's ownership is unavailable")
	case st.Uid != 0 && st.Uid != euid:
		return localOwnerRefusal(name, "a parent directory belongs to another OS user")
	case info.Mode().Perm()&0o002 != 0 && !sticky:
		return localOwnerRefusal(name, "other users can rename entries in a parent directory")
	// Group write is accepted only for the user's own primary group: the
	// user-private-group default (umask 002). A shared group is refused.
	case info.Mode().Perm()&0o020 != 0 && !sticky && st.Gid != egid:
		return localOwnerRefusal(name, "a shared group can rename entries in a parent directory")
	}
	return nil
}

// Magic numbers from statfs(2) for file systems on which SQLite WAL and the
// owner lock are unsafe or ownership is not enforced locally.
// The statfs type is int32 on 32-bit Linux, so the map is keyed by its
// 32-bit pattern to match CIFS/SMB2 there too.
var localOwnerRemoteFS = map[uint32]string{
	0x6969:     "NFS",
	0x517b:     "SMB",
	0xff534d42: "CIFS",
	0xfe534d42: "SMB2",
	0x65735546: "FUSE",
	0x01021997: "9P",
	0x73757245: "Coda",
	0x564c:     "NCP",
	0x6b414653: "AFS",
	0x5346414f: "OpenAFS",
	0x47504653: "GPFS",
	0x00c36400: "CephFS",
}

func localOwnerVolume(dir string) error {
	var fsInfo syscall.Statfs_t
	if err := syscall.Statfs(dir, &fsInfo); err != nil {
		return localOwnerRefusal(dir, "its file system cannot be inspected")
	}
	if kind, remote := localOwnerRemoteFS[uint32(fsInfo.Type)]; remote {
		return localOwnerRefusal(dir, "it is on a "+kind+" file system, not a local volume")
	}
	return nil
}
