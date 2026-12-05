//go:build linux && amd64

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const cutoverTargetMaxStages = 64

type cutoverTargetLinuxFiles struct {
	path, ownerRoot, core, stageName         string
	parent, ownerParent, file, owner         *os.File
	parentID, ownerParentID, fileID, ownerID cutoverTargetIdentity
	state                                    cutoverTargetState
	final, locked                            bool
	leases                                   []*os.File
	breaks                                   chan os.Signal
	done                                     func()
	afterIO                                  func(string) error
	run                                      string
	rollbackJournal                          *os.File
	recovery                                 *cutoverTargetRecovery
}

func openCutoverTargetFiles(ctx context.Context, spec cutoverJournalSpec, manifest cutoverJournalManifest, ownerRoot string, previous *cutoverTargetState, afterIO func(string) error) (cutoverTargetFiles, error) {
	ctx, done, err := beginCutoverFence(ctx)
	if err != nil {
		return nil, err
	}
	s := &cutoverTargetLinuxFiles{path: spec.TargetPath, core: manifest.TargetCoreID, run: manifest.RunID, ownerRoot: ownerRoot, done: done, afterIO: afterIO, breaks: make(chan os.Signal, 1)}
	signal.Notify(s.breaks, unix.SIGIO)
	ok := false
	defer func() {
		if !ok {
			_ = s.close()
		}
	}()
	if err = cutoverFenceCapability(); err != nil {
		return nil, err
	}
	if os.Getegid() != 0 {
		return nil, errCutoverTarget
	}
	if !cutoverJournalPath(ownerRoot) || !canonicalCutoverID(s.core) || manifest.TargetPath != spec.TargetPath {
		return nil, errCutoverTarget
	}
	// The two writable roots must be outside every admitted resource namespace,
	// including aliases that share an inode through a different path spelling.
	paths := []string{filepath.Dir(spec.TargetPath), ownerRoot, spec.Root}
	for _, path := range spec.SourcePaths {
		paths = append(paths, filepath.Dir(path))
	}
	for _, path := range spec.ConfigPaths {
		paths = append(paths, filepath.Dir(path))
	}
	ids := make([]cutoverTargetIdentity, len(paths))
	ancestors := make([]map[[2]uint64]bool, len(paths))
	for i, path := range paths {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		parent, e := cutoverFenceOpenParent(path)
		if e != nil {
			return nil, e
		}
		id, e := cutoverJournalDirectoryIdentity(parent)
		if e == nil && i < 2 {
			e = cutoverTargetParentMetadata(parent)
		}
		if i == 0 {
			s.parent = parent
		} else if i == 1 {
			s.ownerParent = parent
		} else {
			_ = parent.Close()
		}
		if e != nil {
			return nil, e
		}
		ids[i] = cutoverTargetIdentity{Device: id[0], Inode: id[1]}
		ancestors[i], e = cutoverJournalAncestors(path)
		if e != nil {
			return nil, e
		}
		for j := 0; j < i; j++ {
			if j > 1 {
				continue
			}
			if cutoverJournalContains(path, paths[j]) || cutoverJournalContains(paths[j], path) || ancestors[i][[2]uint64{ids[j].Device, ids[j].Inode}] || ancestors[j][id] {
				return nil, errCutoverTarget
			}
		}
	}
	s.parentID, s.ownerParentID = ids[0], ids[1]
	if previous != nil {
		s.state = *previous
		intent := previous.Intent
		if intent.Path != s.path || intent.CoreID != s.core || intent.OwnerRoot != ownerRoot || intent.Parent != s.parentID || intent.OwnerParent != s.ownerParentID || !cutoverTargetStageName(intent.StageName) {
			return nil, errCutoverTarget
		}
		s.stageName = intent.StageName
		if cutoverTargetAbsent(s.parent, filepath.Base(s.path)) == nil {
			if previous.Published || previous.SQLiteStarted {
				return nil, errCutoverTarget
			}
			s.file, err = cutoverTargetOpenFile(s.parent, s.stageName, false)
		} else {
			s.final = true
			s.file, err = cutoverTargetOpenFile(s.parent, filepath.Base(s.path), false)
			if err == nil {
				err = cutoverTargetAbsent(s.parent, s.stageName)
			}
		}
		if err != nil {
			return nil, err
		}
		if err = s.lease(s.file); err != nil {
			return nil, err
		}
		var size int64
		s.fileID, size, err = cutoverTargetFileIdentity(s.file, cutoverTargetMaxBytes)
		if err != nil || s.fileID != intent.File || !previous.SQLiteStarted && size != 0 {
			return nil, errCutoverTarget
		}
	} else if err = cutoverTargetAbsent(s.parent, filepath.Base(s.path)); err != nil {
		return nil, err
	}
	if previous != nil && previous.SQLiteStarted {
		if err = s.openRecovery(ctx); err != nil {
			return nil, err
		}
	}
	if err = s.scan(ctx, previous == nil); err != nil {
		return nil, err
	}
	ownerName := s.core + ".lock"
	if cutoverTargetAbsent(s.ownerParent, ownerName) != nil {
		s.owner, err = cutoverTargetOpenFile(s.ownerParent, ownerName, true)
		if err != nil {
			return nil, err
		}
		s.ownerID, _, err = cutoverTargetFileIdentity(s.owner, 4096)
		if err != nil || s.ownerID.Device != s.ownerParentID.Device {
			return nil, errCutoverTarget
		}
		if previous != nil && s.ownerID != previous.Intent.OwnerFile {
			return nil, errCutoverTarget
		}
		locked, e := tryLockFile(s.owner)
		if e != nil || !locked {
			return nil, errCutoverFenceBusy
		}
		s.locked = true
	} else if previous != nil {
		return nil, errCutoverTarget
	}
	if err = s.check(ctx); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func cutoverTargetParentMetadata(parent *os.File) error {
	var st unix.Stat_t
	if unix.Fstat(int(parent.Fd()), &st) != nil || st.Mode&07000 != 0 {
		return errCutoverTarget
	}
	if err := cutoverFenceExt4(parent); err != nil {
		return err
	}
	flags, err := unix.IoctlGetInt(int(parent.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil || flags & ^(0x80000|0x1000) != 0 {
		return errCutoverTarget
	}
	if n, e := unix.Fgetxattr(int(parent.Fd()), "system.posix_acl_default", nil); e != unix.ENODATA || n > 0 {
		return errCutoverTarget
	}
	return nil
}

func cutoverTargetOpenFile(parent *os.File, name string, writable bool) (*os.File, error) {
	flags := uint64(unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOATIME | unix.O_CLOEXEC)
	if writable {
		flags = uint64(unix.O_RDWR | unix.O_NONBLOCK | unix.O_NOATIME | unix.O_CLOEXEC)
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, errCutoverTarget
	}
	return os.NewFile(uintptr(fd), name), nil
}

func cutoverTargetAbsent(parent *os.File, name string) error {
	var st unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return errCutoverTarget
	}
	return nil
}

func cutoverTargetFileIdentity(file *os.File, limit int64) (cutoverTargetIdentity, int64, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size < 0 || st.Size > limit {
		return cutoverTargetIdentity{}, 0, errCutoverTarget
	}
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil || flags & ^0x80000 != 0 {
		return cutoverTargetIdentity{}, 0, errCutoverTarget
	}
	if n, e := unix.Flistxattr(int(file.Fd()), nil); e != nil || n != 0 {
		return cutoverTargetIdentity{}, 0, errCutoverTarget
	}
	return cutoverTargetIdentity{Device: uint64(st.Dev), Inode: st.Ino}, st.Size, nil
}

func (s *cutoverTargetLinuxFiles) scan(ctx context.Context, reserve bool) error {
	fd, err := unix.Openat(int(s.parent.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if err != nil {
		return errCutoverTarget
	}
	dir := os.NewFile(uintptr(fd), "target directory scan")
	defer dir.Close()
	entries, err := dir.ReadDir(cutoverTargetMaxStages + 3)
	if err != nil && err != io.EOF || len(entries) > cutoverTargetMaxStages+2 {
		return errCutoverTarget
	}
	stages := 0
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return err
		}
		if s.final && entry.Name() == filepath.Base(s.path) {
			continue
		}
		if s.rollbackJournal != nil && entry.Name() == filepath.Base(s.path)+"-journal" {
			continue
		}
		if !cutoverTargetStageName(entry.Name()) {
			return errCutoverTarget
		}
		stages++
		// Retained pre-intent stages are never adopted or removed. Validate only
		// their bounded shape; their names do not prove journal ownership.
		file, e := cutoverTargetOpenFile(s.parent, entry.Name(), false)
		if e != nil {
			return e
		}
		id, size, e := cutoverTargetFileIdentity(file, 0)
		_ = file.Close()
		if e != nil || size != 0 || id.Device != s.parentID.Device {
			return errCutoverTarget
		}
	}
	if reserve {
		stages++
	}
	if stages > cutoverTargetMaxStages {
		return errCutoverTarget
	}
	return nil
}

func (s *cutoverTargetLinuxFiles) lease(file *os.File) error {
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETOWN, os.Getpid()); err != nil {
		return errCutoverFenceUnsupported
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
		return errCutoverFenceBusy
	}
	s.leases = append(s.leases, file)
	return nil
}

func (s *cutoverTargetLinuxFiles) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.breaks:
		return errCutoverFenceBusy
	default:
	}
	for _, file := range s.leases {
		lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0)
		if err != nil || lease != unix.F_RDLCK {
			return errCutoverFenceBusy
		}
	}
	for i, path := range []string{filepath.Dir(s.path), s.ownerRoot} {
		parent, err := cutoverFenceOpenParent(path)
		if err != nil {
			return err
		}
		id, err := cutoverJournalDirectoryIdentity(parent)
		if err == nil {
			err = cutoverTargetParentMetadata(parent)
		}
		_ = parent.Close()
		expected := s.parentID
		if i == 1 {
			expected = s.ownerParentID
		}
		if err != nil || id != [2]uint64{expected.Device, expected.Inode} {
			return errCutoverTarget
		}
	}
	if s.owner != nil {
		id, _, err := cutoverTargetFileIdentity(s.owner, 4096)
		if err != nil || id != s.ownerID || cutoverTargetNamed(s.ownerParent, s.core+".lock", id) != nil {
			return errCutoverTarget
		}
	} else if cutoverTargetAbsent(s.ownerParent, s.core+".lock") != nil {
		return errCutoverTarget
	}
	if s.file != nil {
		id, _, err := cutoverTargetFileIdentity(s.file, cutoverTargetMaxBytes)
		name := s.stageName
		if s.final {
			name = filepath.Base(s.path)
		}
		if err != nil || id != s.fileID || cutoverTargetNamed(s.parent, name, id) != nil {
			return errCutoverTarget
		}
	}
	if !s.final && cutoverTargetAbsent(s.parent, filepath.Base(s.path)) != nil {
		return errCutoverTarget
	}
	if s.final && cutoverTargetAbsent(s.parent, s.stageName) != nil {
		return errCutoverTarget
	}
	if err := s.checkRecovery(); err != nil {
		return err
	}
	return s.scan(ctx, false)
}

func cutoverTargetNamed(parent *os.File, name string, id cutoverTargetIdentity) error {
	var st unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || uint64(st.Dev) != id.Device || st.Ino != id.Inode {
		return errCutoverTarget
	}
	return nil
}

func (s *cutoverTargetLinuxFiles) hook(point string) error {
	if s.afterIO != nil {
		return s.afterIO(point)
	}
	return nil
}

func (s *cutoverTargetLinuxFiles) publish(ctx context.Context, admit func(context.Context, json.RawMessage) error, record func(context.Context, cutoverTargetEvent) error) (state cutoverTargetState, changed bool, err error) {
	if err = s.check(ctx); err != nil {
		return state, false, err
	}
	principal, e := currentPrincipal()
	if e != nil {
		return state, false, e
	}
	ownerRaw, e := json.Marshal(ownerRecord{CoreID: s.core, Principal: principal, PID: os.Getpid(), Acquired: time.Now().UTC().Format(time.RFC3339Nano)})
	if e != nil || len(ownerRaw) > 4095 {
		return state, false, errCutoverTarget
	}
	ownerRaw = append(ownerRaw, '\n')
	if err = admit(ctx, append(json.RawMessage(nil), ownerRaw...)); err != nil {
		return state, false, err
	}
	if s.file == nil {
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return state, false, errCutoverTarget
		}
		s.stageName = ".quipu-target-" + hex.EncodeToString(nonce[:])
	}
	metadata, e := json.Marshal(struct {
		Kind, Path, CoreID, OwnerRoot, StageName string
		UID, GID, Mode                           int
	}{"cutover_target_open", s.path, s.core, s.ownerRoot, s.stageName, 0, 0, 0600})
	if e != nil {
		return state, false, errCutoverTarget
	}
	if err = admit(ctx, append(json.RawMessage(nil), metadata...)); err != nil {
		return state, false, err
	}
	if err = s.admitRecovery(ctx, admit); err != nil {
		return state, false, err
	}
	if err = s.check(ctx); err != nil {
		return state, false, err
	}
	// No content or namespace mutation occurs before the caller's durable
	// admission barrier and these two copied WritePolicy admissions.
	if s.owner == nil {
		if err = s.hook("owner_create_attempt"); err != nil {
			return state, true, err
		}
		fd, e := unix.Openat2(int(s.ownerParent.Fd()), s.core+".lock", &unix.OpenHow{Flags: unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC, Mode: 0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if e != nil {
			return state, true, errCutoverTarget
		}
		s.owner = os.NewFile(uintptr(fd), "cutover owner")
		if unix.Fchmod(fd, 0600) != nil {
			return state, true, errCutoverTarget
		}
		s.ownerID, _, e = cutoverTargetFileIdentity(s.owner, 4096)
		if e != nil {
			return state, true, e
		}
		locked, e := tryLockFile(s.owner)
		if e != nil || !locked {
			return state, true, errCutoverFenceBusy
		}
		s.locked = true
	}
	changed = true
	if s.owner.Truncate(0) != nil {
		return state, true, errCutoverTarget
	}
	if _, err = s.owner.Seek(0, 0); err != nil {
		return state, true, errCutoverTarget
	}
	if n, e := s.owner.Write(ownerRaw); e != nil || n != len(ownerRaw) {
		return state, true, errCutoverTarget
	}
	if s.owner.Sync() != nil || s.ownerParent.Sync() != nil {
		return state, true, errCutoverTarget
	}
	if err = s.hook("owner_synced"); err != nil {
		return state, true, err
	}
	if s.file == nil {
		if err = s.hook("stage_create_attempt"); err != nil {
			return state, true, err
		}
		fd, e := unix.Openat2(int(s.parent.Fd()), s.stageName, &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC, Mode: 0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if e != nil {
			return state, true, errCutoverTarget
		}
		writer := os.NewFile(uintptr(fd), s.stageName)
		if unix.Fchmod(fd, 0600) != nil {
			_ = writer.Close()
			return state, true, errCutoverTarget
		}
		err = writer.Sync()
		closeErr := writer.Close()
		if err != nil || closeErr != nil {
			return state, true, errCutoverTarget
		}
		s.file, err = cutoverTargetOpenFile(s.parent, s.stageName, false)
		if err != nil {
			return state, true, err
		}
		if err = s.lease(s.file); err != nil {
			return state, true, err
		}
		s.fileID, _, err = cutoverTargetFileIdentity(s.file, 0)
		if err != nil || s.fileID.Device != s.parentID.Device {
			return state, true, errCutoverTarget
		}
		if s.parent.Sync() != nil {
			return state, true, errCutoverTarget
		}
		if err = s.hook("stage_synced"); err != nil {
			return state, true, err
		}
		intent := cutoverTargetEvent{Kind: "create_intent", Path: s.path, CoreID: s.core, OwnerRoot: s.ownerRoot, StageName: s.stageName, Parent: s.parentID, File: s.fileID, OwnerParent: s.ownerParentID, OwnerFile: s.ownerID}
		if err = record(ctx, intent); err != nil {
			return state, true, err
		}
		s.state.Intent = intent
		if err = s.hook("intent"); err != nil {
			return state, true, err
		}
	}
	if err = s.check(ctx); err != nil {
		return state, true, err
	}
	if !s.final {
		if unix.Renameat2(int(s.parent.Fd()), s.stageName, int(s.parent.Fd()), filepath.Base(s.path), unix.RENAME_NOREPLACE) != nil {
			return state, true, errCutoverTarget
		}
		s.final = true
		if err = s.hook("renamed"); err != nil {
			return state, true, err
		}
	}
	if !s.state.Published {
		if s.parent.Sync() != nil {
			return state, true, errCutoverTarget
		}
		if err = s.hook("directory_synced"); err != nil {
			return state, true, err
		}
		if err = s.check(ctx); err != nil {
			return state, true, err
		}
		event := s.state.Intent
		event.Kind = "published"
		if err = record(ctx, event); err != nil {
			return state, true, err
		}
		s.state.Published = true
		if err = s.hook("ack"); err != nil {
			return state, true, err
		}
	}
	return s.state, changed, nil
}

func (s *cutoverTargetLinuxFiles) releaseLeases() {
	for _, file := range s.leases {
		_, _ = unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
	}
	s.leases = nil
	if s.breaks != nil {
		signal.Stop(s.breaks)
		s.breaks = nil
	}
	if s.done != nil {
		s.done()
		s.done = nil
	}
}

func (s *cutoverTargetLinuxFiles) size() (int64, error) {
	if s.file == nil {
		return 0, errCutoverTarget
	}
	_, size, err := cutoverTargetFileIdentity(s.file, cutoverTargetMaxBytes)
	return size, err
}

func (s *cutoverTargetLinuxFiles) close() error {
	s.releaseLeases()
	var errs []error
	if s.locked && s.owner != nil {
		errs = append(errs, unlockFile(s.owner))
		s.locked = false
	}
	for _, file := range []*os.File{s.file, s.rollbackJournal, s.owner, s.parent, s.ownerParent} {
		if file != nil {
			errs = append(errs, file.Close())
		}
	}
	s.file, s.owner, s.parent, s.ownerParent = nil, nil, nil, nil
	s.rollbackJournal, s.recovery = nil, nil
	return errors.Join(errs...)
}
