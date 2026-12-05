//go:build linux && amd64

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const cutoverConfigMaxDirectoryEntries = 512
const cutoverConfigMaxStages = 64

type cutoverConfigOpen struct {
	parent, current, stage *os.File
	parentID               [2]uint64
	currentID              cutoverConfigFileIdentity
	alreadyNew             bool
}

type cutoverConfigLinuxPublisher struct {
	plan    cutoverConfigPlan
	fence   cutoverFenceReceipt
	files   []cutoverConfigOpen
	leases  []*os.File
	breaks  chan os.Signal
	done    func()
	afterIO func(string, int) error
}

func openCutoverConfigPublisher(ctx context.Context, plan cutoverConfigPlan, spec cutoverJournalSpec, state cutoverJournalView, afterIO func(string, int) error) (cutoverConfigPublisher, error) {
	ctx, done, err := beginCutoverFence(ctx)
	if err != nil {
		return nil, err
	}
	s := &cutoverConfigLinuxPublisher{plan: plan, done: done, breaks: make(chan os.Signal, 1), afterIO: afterIO}
	signal.Notify(s.breaks, unix.SIGIO)
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	if err = cutoverFenceCapability(); err != nil {
		return nil, err
	}
	if state.Fence == nil || len(plan.Entries) < 1 || len(plan.Entries) > 16 || len(state.Configs) > len(plan.Entries) {
		return nil, errCutoverConfigPublish
	}
	s.fence = cloneCutoverFenceReceipt(*state.Fence)
	// Compare actual directory ancestors, including bind-mount spellings, for
	// all protected roots. Config groups may share one directory, but may not
	// hide under/over the journal, source or target namespace.
	forbidden := []string{spec.Root, filepath.Dir(spec.TargetPath)}
	for _, source := range spec.SourcePaths {
		forbidden = append(forbidden, filepath.Dir(source))
	}
	forbiddenIDs := make([][2]uint64, 0, len(forbidden))
	forbiddenAncestors := make([]map[[2]uint64]bool, 0, len(forbidden))
	for _, path := range forbidden {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		parent, e := cutoverFenceOpenParent(path)
		if e != nil {
			return nil, e
		}
		id, e := cutoverJournalDirectoryIdentity(parent)
		parent.Close()
		if e != nil {
			return nil, e
		}
		ancestors, e := cutoverJournalAncestors(path)
		if e != nil {
			return nil, e
		}
		forbiddenIDs = append(forbiddenIDs, id)
		forbiddenAncestors = append(forbiddenAncestors, ancestors)
	}
	seenFiles := map[[2]uint64]bool{}
	for _, source := range state.Fence.Sources {
		for _, file := range source.Files {
			if file.Present {
				seenFiles[[2]uint64{file.Device, file.Inode}] = true
			}
		}
	}
	parents := map[[2]uint64]string{}
	parentAncestors := map[[2]uint64]map[[2]uint64]bool{}
	newStages := map[[2]uint64]int{}
	stageCounts := map[[2]uint64]int{}
	entryCounts := map[[2]uint64]int{}
	for index, entry := range plan.Entries {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		path := filepath.Dir(entry.ConfigPath)
		parent, e := cutoverFenceOpenParent(path)
		if e != nil {
			return nil, e
		}
		s.files = append(s.files, cutoverConfigOpen{parent: parent})
		h := &s.files[len(s.files)-1]
		h.parentID, e = cutoverJournalDirectoryIdentity(parent)
		if e != nil {
			return nil, e
		}
		if e = cutoverFenceExt4(parent); e != nil {
			return nil, e
		}
		flags, e := unix.IoctlGetInt(int(parent.Fd()), unix.FS_IOC_GETFLAGS)
		if e != nil || flags & ^(0x80000|0x1000) != 0 {
			return nil, errCutoverConfigPublish
		}
		if n, e := unix.Fgetxattr(int(parent.Fd()), "system.posix_acl_default", nil); e != unix.ENODATA || n > 0 {
			return nil, errCutoverConfigPublish
		}
		ancestors, e := cutoverJournalAncestors(path)
		if e != nil {
			return nil, e
		}
		for k, forbiddenPath := range forbidden {
			if cutoverJournalContains(path, forbiddenPath) || cutoverJournalContains(forbiddenPath, path) || ancestors[forbiddenIDs[k]] || forbiddenAncestors[k][h.parentID] {
				return nil, errCutoverConfigPublish
			}
		}
		for previousID, previousPath := range parents {
			if previousID == h.parentID {
				if previousPath != path {
					return nil, errCutoverConfigPublish
				}
			} else if ancestors[previousID] || parentAncestors[previousID][h.parentID] {
				return nil, errCutoverConfigPublish
			}
		}
		if _, exists := parents[h.parentID]; !exists {
			count, entries, e := cutoverConfigCountStages(ctx, parent)
			if e != nil {
				return nil, e
			}
			stageCounts[h.parentID] = count
			entryCounts[h.parentID] = entries
		}
		parents[h.parentID], parentAncestors[h.parentID] = path, ancestors
		h.current, e = cutoverConfigOpenFile(parent, filepath.Base(entry.ConfigPath))
		if e != nil {
			return nil, e
		}
		if e = s.lease(h.current); e != nil {
			return nil, e
		}
		h.currentID, e = cutoverConfigIdentity(h.current)
		if e != nil || h.currentID.Device != h.parentID[0] {
			return nil, errCutoverConfigPublish
		}
		key := [2]uint64{h.currentID.Device, h.currentID.Inode}
		if seenFiles[key] {
			return nil, errCutoverConfigPublish
		}
		seenFiles[key] = true
		if index >= len(state.Configs) {
			if h.currentID.SHA256 != entry.BeforeDigest || h.currentID.Bytes != int64(len(entry.Original)) {
				return nil, errCutoverConfigPublish
			}
			newStages[h.parentID]++
			continue
		}
		previous := state.Configs[index]
		intent := previous.Intent
		if h.parentID != [2]uint64{intent.ParentDevice, intent.ParentInode} {
			return nil, errCutoverConfigPublish
		}
		switch h.currentID {
		case intent.After:
			h.alreadyNew = true
			if e = cutoverConfigAbsent(parent, intent.StageName); e != nil {
				return nil, e
			}
		case intent.Before:
			if previous.Published {
				return nil, errCutoverConfigPublish
			}
			h.stage, e = cutoverConfigOpenFile(parent, intent.StageName)
			if e != nil {
				return nil, e
			}
			if e = s.lease(h.stage); e != nil {
				return nil, e
			}
			stageID, e := cutoverConfigIdentity(h.stage)
			if e != nil || stageID != intent.After || seenFiles[[2]uint64{stageID.Device, stageID.Inode}] {
				return nil, errCutoverConfigPublish
			}
			seenFiles[[2]uint64{stageID.Device, stageID.Inode}] = true
		default:
			return nil, errCutoverConfigPublish
		}
	}
	for parent, count := range newStages {
		if stageCounts[parent]+count > cutoverConfigMaxStages || entryCounts[parent]+count > cutoverConfigMaxDirectoryEntries {
			return nil, errCutoverConfigPublish
		}
	}
	if err = s.check(ctx); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func cutoverConfigOpenFile(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOATIME | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, errCutoverConfigPublish
	}
	return os.NewFile(uintptr(fd), name), nil
}

func cutoverConfigAbsent(parent *os.File, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
		return errCutoverConfigPublish
	}
	return nil
}

func cutoverConfigIdentity(file *os.File) (cutoverConfigFileIdentity, error) {
	var st unix.Stat_t
	bad := func() (cutoverConfigFileIdentity, error) { return cutoverConfigFileIdentity{}, errCutoverConfigPublish }
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07022 != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > cutoverConfigMaxBytes {
		return bad()
	}
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil || flags & ^0x80000 != 0 {
		return bad()
	}
	if n, err := unix.Flistxattr(int(file.Fd()), nil); err != nil || n != 0 {
		return bad()
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return bad()
	}
	raw, err := io.ReadAll(io.LimitReader(file, cutoverConfigMaxBytes+1))
	if err != nil || int64(len(raw)) != st.Size {
		return bad()
	}
	return cutoverConfigFileIdentity{Device: uint64(st.Dev), Inode: st.Ino, Bytes: st.Size, SHA256: cutoverDigest(raw), Mode: st.Mode & 0777, GID: st.Gid}, nil
}

func cutoverConfigCountStages(ctx context.Context, parent *os.File) (int, int, error) {
	fd, err := unix.Openat(int(parent.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if err != nil {
		return 0, 0, errCutoverConfigPublish
	}
	file := os.NewFile(uintptr(fd), "config directory scan")
	defer file.Close()
	entries, err := file.ReadDir(cutoverConfigMaxDirectoryEntries + 1)
	if err != nil && err != io.EOF || len(entries) > cutoverConfigMaxDirectoryEntries {
		return 0, 0, errCutoverConfigPublish
	}
	count := 0
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return 0, 0, err
		}
		if cutoverConfigStageName(entry.Name()) {
			count++
		}
	}
	if count > cutoverConfigMaxStages {
		return 0, 0, errCutoverConfigPublish
	}
	return count, len(entries), nil
}

func (s *cutoverConfigLinuxPublisher) lease(file *os.File) error {
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETOWN, os.Getpid()); err != nil {
		return errCutoverFenceUnsupported
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
		return errCutoverFenceBusy
	}
	s.leases = append(s.leases, file)
	return nil
}

func (s *cutoverConfigLinuxPublisher) check(ctx context.Context) error {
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
	for index, h := range s.files {
		parent, err := cutoverFenceOpenParent(filepath.Dir(s.plan.Entries[index].ConfigPath))
		if err != nil {
			return err
		}
		id, err := cutoverJournalDirectoryIdentity(parent)
		parent.Close()
		if err != nil || id != h.parentID {
			return errCutoverConfigPublish
		}
		var st unix.Stat_t
		if unix.Fstatat(int(h.parent.Fd()), filepath.Base(s.plan.Entries[index].ConfigPath), &st, unix.AT_SYMLINK_NOFOLLOW) != nil || [2]uint64{uint64(st.Dev), st.Ino} != [2]uint64{h.currentID.Device, h.currentID.Inode} {
			return errCutoverConfigPublish
		}
	}
	// Admission callbacks precede these checks. Revalidate the actual source
	// fence without recursively acquiring the process slot already held here.
	return verifyCutoverFenceWithinSlot(ctx, s.fence)
}

func (s *cutoverConfigLinuxPublisher) hook(stage string, index int) error {
	if s.afterIO != nil {
		return s.afterIO(stage, index)
	}
	return nil
}

func (s *cutoverConfigLinuxPublisher) publish(ctx context.Context, index int, entry cutoverConfigEntry, previous *cutoverConfigPublishState, admit func(context.Context, json.RawMessage) error, record func(context.Context, cutoverConfigPublishEvent) error) (changed bool, err error) {
	if err = s.check(ctx); err != nil {
		return false, err
	}
	h := &s.files[index]
	var intent cutoverConfigPublishEvent
	if previous != nil {
		intent = previous.Intent
		if previous.Published {
			return false, nil
		}
	}
	// An earlier intent is not current content admission, including when the
	// rename survived but its acknowledgement did not. Fully published entries
	// above are exact read-only replay and perform no new content publication.
	if err = admit(ctx, entry.Published); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, err
	}
	if err = s.check(ctx); err != nil {
		return false, err
	}
	if previous == nil {
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return false, errCutoverConfigPublish
		}
		name := ".quipu-cutover-" + hex.EncodeToString(nonce[:])
		// Once creation is attempted, any error may leave an unobserved stage.
		// Reopen must recount the bounded directory before any further action.
		if err = s.hook("stage_create_attempt", index); err != nil {
			return true, err
		}
		fd, e := unix.Openat2(int(h.parent.Fd()), name, &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW, Mode: 0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if e != nil {
			return true, errCutoverConfigPublish
		}
		changed = true
		writer := os.NewFile(uintptr(fd), name)
		defer writer.Close()
		if err = s.hook("stage_created", index); err != nil {
			return true, err
		}
		if unix.Fchown(fd, 0, int(h.currentID.GID)) != nil || unix.Fchmod(fd, h.currentID.Mode) != nil {
			return true, errCutoverConfigPublish
		}
		n, e := writer.Write(entry.Published)
		if e != nil || n != len(entry.Published) {
			return true, errCutoverConfigPublish
		}
		if err = s.hook("stage_written", index); err != nil {
			return true, err
		}
		if err = s.check(ctx); err != nil {
			return true, err
		}
		if writer.Sync() != nil {
			return true, errCutoverConfigPublish
		}
		if err = s.hook("stage_synced", index); err != nil {
			return true, err
		}
		if writer.Close() != nil {
			return true, errCutoverConfigPublish
		}
		h.stage, err = cutoverConfigOpenFile(h.parent, name)
		if err != nil {
			return true, err
		}
		if err = s.lease(h.stage); err != nil {
			return true, err
		}
		stageID, e := cutoverConfigIdentity(h.stage)
		if e != nil || stageID.SHA256 != entry.AfterDigest || stageID.Bytes != int64(len(entry.Published)) || stageID.Mode != h.currentID.Mode || stageID.GID != h.currentID.GID {
			return true, errCutoverConfigPublish
		}
		// Persist the named stage as well as its bytes BEFORE publishing an
		// intent that depends on finding that exact inode after a restart.
		if h.parent.Sync() != nil {
			return true, errCutoverConfigPublish
		}
		if err = s.hook("stage_directory_synced", index); err != nil {
			return true, err
		}
		intent = cutoverConfigPublishEvent{Kind: "replace_intent", PlanDigest: s.plan.Digest, Path: entry.ConfigPath, StageName: name, Index: index, ParentDevice: h.parentID[0], ParentInode: h.parentID[1], Before: h.currentID, After: stageID}
		if err = record(ctx, intent); err != nil {
			return true, err
		}
		if err = s.hook("intent", index); err != nil {
			return true, err
		}
	}
	if !h.alreadyNew {
		if err = s.check(ctx); err != nil {
			return changed, err
		}
		current, e := cutoverConfigIdentity(h.current)
		stage, se := cutoverConfigIdentity(h.stage)
		var st unix.Stat_t
		if e != nil || se != nil || current != intent.Before || stage != intent.After || unix.Fstatat(int(h.parent.Fd()), intent.StageName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || [2]uint64{uint64(st.Dev), st.Ino} != [2]uint64{stage.Device, stage.Inode} {
			return changed, errCutoverConfigPublish
		}
		if err = s.check(ctx); err != nil {
			return changed, err
		}
		// Protected root-owned directories/files exclude ordinary namespace and
		// content writers; existing writers prevented preflight leases. Privileged
		// writers must remain trusted/quiescent even across process suspension.
		if unix.Renameat2(int(h.parent.Fd()), intent.StageName, int(h.parent.Fd()), filepath.Base(entry.ConfigPath), 0) != nil {
			return true, errCutoverConfigPublish
		}
		changed, h.alreadyNew, h.currentID = true, true, intent.After
		if err = s.hook("renamed", index); err != nil {
			return true, err
		}
	}
	if h.parent.Sync() != nil {
		return true, errCutoverConfigPublish
	}
	if err = s.hook("directory_synced", index); err != nil {
		return true, err
	}
	if err = s.check(ctx); err != nil {
		return true, err
	}
	intent.Kind = "published"
	if err = record(ctx, intent); err != nil {
		return true, err
	}
	if err = s.hook("ack", index); err != nil {
		return true, err
	}
	return true, nil
}

func (s *cutoverConfigLinuxPublisher) close() {
	for _, file := range s.leases {
		_, _ = unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
	}
	for _, h := range s.files {
		if h.current != nil {
			h.current.Close()
		}
		if h.stage != nil {
			h.stage.Close()
		}
		if h.parent != nil {
			h.parent.Close()
		}
	}
	if s.breaks != nil {
		signal.Stop(s.breaks)
	}
	if s.done != nil {
		s.done()
	}
}
