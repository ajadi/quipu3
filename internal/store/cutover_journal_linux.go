//go:build linux && amd64

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type cutoverJournalDisk struct {
	root *os.File
	lock *os.File
	// Private fault boundary for disposable fixture tests; nil in production.
	afterIO func(string) error
}

func validateCutoverJournalFence(receipt cutoverFenceReceipt) error {
	_, err := validateCutoverFenceReceipt(receipt)
	return err
}

func openCutoverJournalStorage(ctx context.Context, spec cutoverJournalSpec) (cutoverJournalStorage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A journal that could never fence its sources is not opened for writing.
	if err := cutoverFenceCapability(); err != nil {
		return nil, err
	}
	if len(spec.SourcePaths) == 0 || len(spec.SourcePaths) > cutoverFenceMaxSources || len(spec.ConfigPaths) == 0 || len(spec.ConfigPaths) > 16 || !cutoverJournalPath(spec.Root) {
		return nil, errCutoverJournalUnsafe
	}
	root, err := cutoverFenceOpenParent(spec.Root)
	if err != nil {
		return nil, err
	}
	disk := &cutoverJournalDisk{root: root}
	ok := false
	defer func() {
		if !ok {
			_ = disk.close()
		}
	}()
	if err = cutoverFenceExt4(root); err != nil {
		return nil, err
	}
	rootIdentity, err := cutoverJournalDirectoryIdentity(root)
	if err != nil {
		return nil, err
	}
	rootAncestors, err := cutoverJournalAncestors(spec.Root)
	if err != nil {
		return nil, err
	}
	paths := append(append([]string(nil), spec.SourcePaths...), spec.TargetPath)
	paths = append(paths, spec.ConfigPaths...)
	seen := make(map[string]bool)
	for _, path := range paths {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if !cutoverJournalPath(path) || seen[path] || path == "/" {
			return nil, errCutoverJournalUnsafe
		}
		seen[path] = true
		parentPath := filepath.Dir(path)
		if parentPath == "/" || cutoverJournalContains(spec.Root, parentPath) || cutoverJournalContains(parentPath, spec.Root) {
			return nil, errCutoverJournalUnsafe
		}
		parent, openErr := cutoverFenceOpenParent(parentPath)
		if openErr != nil {
			return nil, openErr
		}
		parentIdentity, identityErr := cutoverJournalDirectoryIdentity(parent)
		_ = parent.Close()
		if identityErr != nil {
			return nil, identityErr
		}
		ancestors, ancestorErr := cutoverJournalAncestors(parentPath)
		if ancestorErr != nil || rootAncestors[parentIdentity] || ancestors[rootIdentity] {
			return nil, errCutoverJournalUnsafe
		}
	}
	// Refuse an unrelated directory before creating even the empty lock file.
	if _, _, err = disk.entries(ctx); err != nil {
		return nil, err
	}
	fd, err := unix.Openat2(int(root.Fd()), "coordinator.lock", &unix.OpenHow{
		Flags: unix.O_RDWR | unix.O_CREAT | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Mode:  0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, errCutoverJournalUnsafe
	}
	disk.lock = os.NewFile(uintptr(fd), "coordinator.lock")
	if _, err = cutoverJournalPrivateFile(disk.lock, 0); err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if err == unix.EWOULDBLOCK || err == unix.EAGAIN {
			return nil, errCutoverJournalBusy
		}
		return nil, errCutoverJournalUnsafe
	}
	// Never unlink the lock, including on Close: cooperating processes must
	// always lock the same inode, and a process restart must find that inode.
	if disk.lock.Sync() != nil || root.Sync() != nil {
		return nil, errCutoverJournalPoisoned
	}
	ok = true
	return disk, nil
}

func cutoverJournalContains(parent, path string) bool {
	return parent == path || strings.HasPrefix(path, parent+string(filepath.Separator))
}

func cutoverJournalDirectoryIdentity(file *os.File) ([2]uint64, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 {
		return [2]uint64{}, errCutoverJournalUnsafe
	}
	return [2]uint64{uint64(st.Dev), st.Ino}, nil
}

// Compare ancestor inode identities as well as path spelling, so a bind-mount
// alias cannot hide the coordinator inside a protected source/config parent.
func cutoverJournalAncestors(path string) (map[[2]uint64]bool, error) {
	file, err := cutoverFenceOpenParent(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	identities := make(map[[2]uint64]bool)
	for i := 0; i < 34; i++ {
		identity, err := cutoverJournalDirectoryIdentity(file)
		if err != nil {
			return nil, err
		}
		if identities[identity] {
			return identities, nil
		}
		identities[identity] = true
		fd, err := unix.Openat(int(file.Fd()), "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NOATIME, 0)
		if err != nil {
			return nil, errCutoverJournalUnsafe
		}
		_ = file.Close()
		file = os.NewFile(uintptr(fd), "ancestor")
	}
	return nil, errCutoverJournalUnsafe
}

func cutoverJournalPrivateFile(file *os.File, limit int64) (int64, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 ||
		st.Nlink != 1 || st.Size < 0 || st.Size > limit {
		return 0, errCutoverJournalUnsafe
	}
	return st.Size, nil
}

func (d *cutoverJournalDisk) open(name string) (*os.File, error) {
	fd, err := unix.Openat2(int(d.root.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOATIME | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, errCutoverJournalUnsafe
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (d *cutoverJournalDisk) entries(ctx context.Context) ([]string, []string, error) {
	fd, err := unix.Openat(int(d.root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if err != nil {
		return nil, nil, errCutoverJournalUnsafe
	}
	directory := os.NewFile(uintptr(fd), "journal scan")
	defer directory.Close()
	limit := cutoverJournalMaxRecords + cutoverJournalMaxTemps + cutoverVectorArtifactMaxFiles + 1
	entries, err := directory.ReadDir(limit + 1)
	if err != nil && err != io.EOF || len(entries) > limit {
		return nil, nil, errCutoverJournalUnsafe
	}
	var records, temps []string
	var artifacts int
	var artifactBytes int64
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return nil, nil, err
		}
		name := entry.Name()
		if name == "coordinator.lock" {
			file, err := d.open(name)
			if err != nil {
				return nil, nil, err
			}
			_, err = cutoverJournalPrivateFile(file, 0)
			_ = file.Close()
			if err != nil {
				return nil, nil, err
			}
		} else if cutoverVectorArtifactName(name) || cutoverReplayArtifactName(name) {
			// Unreferenced, possibly partial files are bounded leftovers, never
			// a substitute for a missing prepared record.
			file, err := d.open(name)
			if err != nil {
				return nil, nil, err
			}
			id, err := cutoverVectorArtifactStat(file, name)
			_ = file.Close()
			if err != nil {
				return nil, nil, err
			}
			artifacts++
			artifactBytes += id.Bytes
			if artifacts > cutoverVectorArtifactMaxFiles || artifactBytes > cutoverVectorArtifactMaxBytes {
				return nil, nil, errCutoverJournalUnsafe
			}
		} else if len(name) == 15 && strings.HasSuffix(name, ".record") && strings.Trim(name[:8], "0123456789") == "" {
			records = append(records, name)
		} else if len(name) == 41 && strings.HasPrefix(name, ".pending-") && strings.Trim(name[9:], "0123456789abcdef") == "" {
			// A private uncommitted temp is not authority, regardless of its
			// bytes. Never promote it or use it to bridge a missing record.
			file, err := d.open(name)
			if err != nil {
				return nil, nil, err
			}
			_, err = cutoverJournalPrivateFile(file, cutoverJournalMaxRecord)
			_ = file.Close()
			if err != nil {
				return nil, nil, err
			}
			temps = append(temps, name)
		} else {
			return nil, nil, errCutoverJournalUnsafe
		}
	}
	if len(records) > cutoverJournalMaxRecords || len(temps) > cutoverJournalMaxTemps {
		return nil, nil, errCutoverJournalUnsafe
	}
	sort.Strings(records)
	for i, name := range records {
		if name != cutoverJournalRecordName(uint64(i+1)) {
			return nil, nil, errCutoverJournalUnsafe
		}
	}
	return records, temps, nil
}

func (d *cutoverJournalDisk) load(ctx context.Context, consume func([]byte) error) error {
	records, _, err := d.entries(ctx)
	if err != nil {
		return err
	}
	var total int64
	for _, name := range records {
		if err = ctx.Err(); err != nil {
			return err
		}
		file, err := d.open(name)
		if err != nil {
			return err
		}
		size, err := cutoverJournalPrivateFile(file, cutoverJournalMaxRecord)
		if err != nil {
			_ = file.Close()
			return err
		}
		total += size
		if total > cutoverJournalMaxBytes {
			_ = file.Close()
			return errCutoverJournalUnsafe
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, cutoverJournalMaxRecord+1))
		_ = file.Close()
		if readErr != nil || int64(len(raw)) != size {
			return errCutoverJournalUnsafe
		}
		var sequence uint64
		sequence, err = strconv.ParseUint(name[:8], 10, 64)
		if err != nil {
			return errCutoverJournalUnsafe
		}
		r, decodeErr := decodeCutoverJournalRecord(raw)
		if decodeErr != nil || r.Sequence != sequence {
			return errCutoverJournalUnsafe
		}
		if err = consume(raw); err != nil {
			return err
		}
	}
	// A previous publisher may have died after rename but before directory
	// sync. Adopt every observed valid published record, then make that tail
	// durable before returning an actionable handle. Never discard that tail.
	if err = d.root.Sync(); err != nil {
		return errCutoverJournalPoisoned
	}
	return ctx.Err()
}

func (d *cutoverJournalDisk) step(name string) error {
	if d.afterIO != nil {
		return d.afterIO(name)
	}
	return nil
}

func (d *cutoverJournalDisk) publish(ctx context.Context, sequence uint64, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := ".pending-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat2(int(d.root.Fd()), temp, &unix.OpenHow{
		Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Mode:  0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), temp)
	defer file.Close()
	if _, err = cutoverJournalPrivateFile(file, 0); err != nil {
		return err
	}
	if err = d.step("temp_created"); err != nil {
		return err
	}
	n, err := file.Write(raw)
	if err != nil || n != len(raw) {
		return fmt.Errorf("journal write failed: %w", io.ErrShortWrite)
	}
	if err = d.step("written"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = d.step("file_synced"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = unix.Renameat2(int(d.root.Fd()), temp, int(d.root.Fd()), cutoverJournalRecordName(sequence), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = d.step("published"); err != nil {
		return err
	}
	// Finish the directory sync even if cancellation follows publication.
	if err = d.root.Sync(); err != nil {
		return err
	}
	if err = d.step("dir_synced"); err != nil {
		return err
	}
	return nil
}

func (d *cutoverJournalDisk) close() error {
	var first error
	if d.lock != nil {
		first = d.lock.Close()
		d.lock = nil
	}
	if d.root != nil {
		if err := d.root.Close(); first == nil {
			first = err
		}
		d.root = nil
	}
	return first
}
