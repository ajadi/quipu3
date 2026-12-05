//go:build linux && amd64

package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	cutoverImmutable = 0x10
	// The initial tested profile excludes append-only, encryption, verity,
	// DAX, casefold and other untested inode behaviors.
	cutoverAllowedOriginalFlags = 0x80000 | 0x1000 | 0x80 | 0x40
)

// Linux leases deliver process signals; serialize this private operation and
// observe SIGIO without changing global signal disposition or lease sysctls.
var cutoverFenceSlot = make(chan struct{}, 1)

type cutoverFenceHandle struct {
	file   *os.File
	lease  bool
	source int
	object int
}

type cutoverFenceSession struct {
	receipt cutoverFenceReceipt
	handles []cutoverFenceHandle
	breaks  chan os.Signal
}

func beginCutoverFence(ctx context.Context) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, cutoverFenceTimeout)
	select {
	case cutoverFenceSlot <- struct{}{}:
		return ctx, func() { <-cutoverFenceSlot; cancel() }, nil
	case <-ctx.Done():
		cancel()
		return nil, nil, ctx.Err()
	}
}

func fenceCutoverSources(ctx context.Context, sources []cutoverFenceSource, journal cutoverFenceJournal) (*cutoverFenceReceipt, error) {
	ctx, done, err := beginCutoverFence(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if journal == nil {
		return nil, errCutoverFenceJournal
	}
	if err = cutoverFenceCapability(); err != nil {
		return nil, err
	}
	s := &cutoverFenceSession{receipt: cutoverFenceReceipt{Format: cutoverFenceFormat}, breaks: make(chan os.Signal, 1)}
	signal.Notify(s.breaks, unix.SIGIO)
	defer s.close()
	// Complete every platform, shape, identity, byte and quiescence preflight
	// for ALL sources before journaling or changing any source flag.
	if err = s.openSources(ctx, sources, true); err != nil {
		return nil, err
	}
	if err = s.check(ctx, false); err != nil {
		return nil, err
	}
	result := cloneCutoverFenceReceipt(s.receipt)
	if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "prepared", Receipt: result}); err != nil {
		return &result, err
	}
	for _, h := range s.handles { // each parent first: absent sidecars cannot appear
		node := s.node(h)
		flags := node.OriginalFlags | cutoverImmutable
		intended := cloneCutoverFenceReceipt(result)
		intended.Sources[h.source].FreezeIntent[h.object] = true
		if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "set_intent", Receipt: intended, Source: h.source, Object: h.object, Flags: flags}); err != nil {
			return &result, err
		}
		result = intended
		if err = s.quiescent(ctx); err != nil {
			return &result, err
		}
		if unix.IoctlSetPointerInt(int(h.file.Fd()), unix.FS_IOC_SETFLAGS, flags) != nil || h.file.Sync() != nil {
			return &result, errCutoverFenceUnsafe
		}
	}
	// Leases cover the check-to-set interval; no lease is relied on after
	// return. A break/timeout, swapped inode, new sidecar or changed byte
	// leaves a partial fence for explicit recovery, never a success receipt.
	if err = s.check(ctx, true); err != nil {
		return &result, err
	}
	completed := cloneCutoverFenceReceipt(result)
	completed.Complete = true
	if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "fenced", Receipt: completed}); err != nil {
		return &result, err
	}
	return &completed, nil
}

func (s *cutoverFenceSession) close() {
	for _, h := range s.handles {
		if h.lease {
			_, _ = unix.FcntlInt(h.file.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
		}
		_ = h.file.Close()
	}
	if s.breaks != nil {
		signal.Stop(s.breaks)
	}
}

func (s *cutoverFenceSession) node(h cutoverFenceHandle) cutoverFenceNode {
	if h.object == 0 {
		return s.receipt.Sources[h.source].Parent
	}
	return s.receipt.Sources[h.source].Files[h.object-1]
}

func cutoverFenceCapability() error {
	// Root-owned/protected ancestors also prevent an unprivileged process
	// from replacing an ancestor above the immutable dedicated directory.
	// Administrative flag removal, mounts and raw block access are outside
	// the old-client threat model: those can defeat every filesystem fence.
	if os.Geteuid() != 0 {
		return errCutoverFenceUnsupported
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if unix.Capget(&header, &data[0]) != nil || data[0].Effective&(1<<unix.CAP_LINUX_IMMUTABLE) == 0 {
		return errCutoverFenceUnsupported
	}
	value, err := cutoverFenceReadMetadata("/proc/sys/fs/lease-break-time", 64)
	seconds, parseErr := strconv.Atoi(strings.TrimSpace(string(value)))
	if err != nil || parseErr != nil || seconds < 2*int(cutoverFenceTimeout/time.Second) {
		return errCutoverFenceUnsupported
	}
	return nil
}

func cutoverFenceReadMetadata(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errCutoverFenceUnsupported
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errCutoverFenceUnsupported
	}
	return b, nil
}

func cutoverFenceExt4(file *os.File) error {
	var fs unix.Statfs_t
	if unix.Fstatfs(int(file.Fd()), &fs) != nil || uint64(fs.Type) != 0xef53 || fs.Flags&unix.ST_RDONLY != 0 {
		return errCutoverFenceUnsupported
	}
	// ext2/3 share the statfs magic. Bind the actual fd's mount ID to the
	// kernel mount table instead of inferring ext4 from a path prefix.
	info, err := cutoverFenceReadMetadata(fmt.Sprintf("/proc/self/fdinfo/%d", file.Fd()), 4096)
	if err != nil {
		return err
	}
	var mountID string
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "mnt_id:" {
			mountID = fields[1]
		}
	}
	mounts, err := cutoverFenceReadMetadata("/proc/self/mountinfo", 1<<20)
	if err != nil || mountID == "" {
		return errCutoverFenceUnsupported
	}
	for _, line := range strings.Split(string(mounts), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[0] != mountID {
			continue
		}
		for i := 6; i+3 < len(fields); i++ {
			if fields[i] == "-" && fields[i+1] == "ext4" {
				return nil
			}
		}
	}
	return errCutoverFenceUnsupported
}

func cutoverFenceOpenParent(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || path == "/" {
		return nil, errCutoverFenceUnsafe
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) > 32 {
		return nil, errCutoverFenceUnsafe
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if err != nil {
		return nil, errCutoverFenceUnsupported
	}
	for _, part := range parts {
		var st unix.Stat_t
		// Root-owned sticky directories such as /var/tmp are safe: their
		// child must also be root-owned, including the dedicated parent.
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			unix.Close(fd)
			return nil, errCutoverFenceUnsafe
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NOATIME, 0)
		unix.Close(fd)
		if openErr != nil {
			return nil, errCutoverFenceUnsafe
		}
		fd = next
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 {
			unix.Close(fd)
			return nil, errCutoverFenceUnsafe
		}
	}
	// Leases cannot stop rename/unlink before the immutable directory flag is
	// set. Its own mode/ACL mask must prevent all non-owner namespace writes;
	// the sticky exception for ancestors does not protect entries inside it.
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0022 != 0 {
		unix.Close(fd)
		return nil, errCutoverFenceUnsafe
	}
	return os.NewFile(uintptr(fd), path), nil
}

func cutoverFenceStat(file *os.File, directory bool) (cutoverFenceNode, error) {
	return cutoverFenceStatIdentity(file, directory, false)
}

// Recovery can encounter a hard link created before the immutable bit was set.
// It must clear only the recorded dev/inode, including all aliases of that same
// inode. Successful fencing and verification still require exactly one link.
func cutoverFenceStatIdentity(file *os.File, directory, recovery bool) (cutoverFenceNode, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || directory && st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		!directory && (st.Mode&unix.S_IFMT != unix.S_IFREG || !recovery && st.Nlink != 1 || st.Size < 0) {
		return cutoverFenceNode{}, errCutoverFenceUnsafe
	}
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil || flags & ^(cutoverAllowedOriginalFlags|cutoverImmutable) != 0 {
		return cutoverFenceNode{}, errCutoverFenceUnsupported
	}
	return cutoverFenceNode{Path: file.Name(), Present: true, Device: uint64(st.Dev), Inode: st.Ino, OriginalFlags: flags}, nil
}

func (s *cutoverFenceSession) openSources(ctx context.Context, sources []cutoverFenceSource, leases bool) error {
	if len(sources) == 0 || len(sources) > cutoverFenceMaxSources {
		return errCutoverFenceUnsafe
	}
	seen := make(map[[2]uint64]bool)
	var total int64
	for i, source := range sources {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !filepath.IsAbs(source.Path) || filepath.Clean(source.Path) != source.Path || !source.Files[0].Present {
			return errCutoverFenceUnsafe
		}
		parent, err := cutoverFenceOpenParent(filepath.Dir(source.Path))
		if err != nil {
			return err
		}
		s.handles = append(s.handles, cutoverFenceHandle{file: parent, source: i})
		if err = cutoverFenceExt4(parent); err != nil {
			return err
		}
		p, err := cutoverFenceStat(parent, true)
		if err != nil {
			return err
		}
		if seen[[2]uint64{p.Device, p.Inode}] || leases && p.OriginalFlags&cutoverImmutable != 0 {
			return errCutoverFenceUnsafe
		}
		seen[[2]uint64{p.Device, p.Inode}] = true
		s.receipt.Sources = append(s.receipt.Sources, cutoverFenceSourceReceipt{Parent: p})
		for j, suffix := range []string{"", "-wal", "-shm"} {
			expected := source.Files[j]
			if expected.Bytes < 0 || expected.Bytes > cutoverMaxSourceBytes || !expected.Present && expected != (cutoverFile{}) {
				return errCutoverFenceUnsafe
			}
			total += expected.Bytes
			if total > cutoverMaxSourceBytes {
				return errCutoverFenceUnsafe
			}
			path := source.Path + suffix
			fd, openErr := unix.Openat2(int(parent.Fd()), filepath.Base(path), &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOATIME | unix.O_NONBLOCK,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
			})
			if openErr == unix.ENOENT && !expected.Present {
				s.receipt.Sources[i].Files[j] = cutoverFenceNode{Path: path}
				continue
			}
			if openErr != nil {
				return errCutoverFenceUnsafe
			}
			file := os.NewFile(uintptr(fd), path)
			s.handles = append(s.handles, cutoverFenceHandle{file: file, source: i, object: j + 1})
			node, statErr := cutoverFenceStat(file, false)
			if statErr != nil {
				return statErr
			}
			if !expected.Present || node.Device != p.Device || seen[[2]uint64{node.Device, node.Inode}] || leases && node.OriginalFlags&cutoverImmutable != 0 {
				return errCutoverFenceUnsafe
			}
			seen[[2]uint64{node.Device, node.Inode}] = true
			node.File = expected
			s.receipt.Sources[i].Files[j] = node
			if leases {
				if _, err = unix.FcntlInt(file.Fd(), unix.F_SETOWN, os.Getpid()); err != nil {
					return errCutoverFenceUnsupported
				}
				if _, err = unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
					return errCutoverFenceBusy
				}
				s.handles[len(s.handles)-1].lease = true
			}
		}
		if err = s.directory(i); err != nil {
			return err
		}
	}
	return nil
}

func (s *cutoverFenceSession) quiescent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.breaks != nil {
		select {
		case <-s.breaks:
			return errCutoverFenceBusy
		default:
		}
	}
	for _, h := range s.handles {
		if h.lease {
			lease, err := unix.FcntlInt(h.file.Fd(), unix.F_GETLEASE, 0)
			if err != nil || lease != unix.F_RDLCK {
				return errCutoverFenceBusy
			}
		}
	}
	return nil
}

func (s *cutoverFenceSession) directory(index int) error {
	r := s.receipt.Sources[index]
	parent, err := cutoverFenceOpenParent(r.Parent.Path)
	if err != nil {
		return err
	}
	defer parent.Close()
	actual, err := cutoverFenceStat(parent, true)
	if err != nil || actual.Device != r.Parent.Device || actual.Inode != r.Parent.Inode {
		return errCutoverFenceUnsafe
	}
	names, err := parent.Readdirnames(4)
	if err != nil && err != io.EOF || len(names) > 3 {
		return errCutoverFenceUnsafe
	}
	expected := make(map[string]cutoverFenceNode)
	for _, node := range r.Files {
		if node.Present {
			expected[filepath.Base(node.Path)] = node
		}
	}
	if len(names) != len(expected) {
		return errCutoverFenceUnsafe
	}
	for _, name := range names {
		node, ok := expected[name]
		var stat unix.Stat_t
		if !ok || unix.Fstatat(int(parent.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			uint64(stat.Dev) != node.Device || stat.Ino != node.Inode || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return errCutoverFenceUnsafe
		}
	}
	return nil
}

func cutoverFenceHash(ctx context.Context, file *os.File, expected cutoverFile) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return errCutoverFenceUnsafe
	}
	hash := sha256.New()
	buffer := make([]byte, 64<<10)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.Read(buffer)
		size += int64(n)
		if size > expected.Bytes {
			return errCutoverFenceUnsafe
		}
		hash.Write(buffer[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return errCutoverFenceUnsafe
		}
	}
	if size != expected.Bytes || fmt.Sprintf("%x", hash.Sum(nil)) != expected.SHA256 {
		return errCutoverFenceUnsafe
	}
	return nil
}

func (s *cutoverFenceSession) check(ctx context.Context, frozen bool) error {
	if err := s.quiescent(ctx); err != nil {
		return err
	}
	for _, h := range s.handles {
		expected := s.node(h)
		actual, err := cutoverFenceStat(h.file, h.object == 0)
		flags := expected.OriginalFlags
		if frozen {
			flags |= cutoverImmutable
		}
		if err != nil || actual.Device != expected.Device || actual.Inode != expected.Inode || actual.OriginalFlags != flags {
			return errCutoverFenceUnsafe
		}
		if h.object != 0 {
			if err = cutoverFenceHash(ctx, h.file, expected.File); err != nil {
				return err
			}
		}
	}
	for i := range s.receipt.Sources {
		if err := s.directory(i); err != nil {
			return err
		}
	}
	return s.quiescent(ctx)
}

func validateCutoverFenceReceipt(receipt cutoverFenceReceipt) ([]cutoverFenceSource, error) {
	if receipt.Format != cutoverFenceFormat || len(receipt.Sources) == 0 || len(receipt.Sources) > cutoverFenceMaxSources {
		return nil, errCutoverFenceUnsafe
	}
	sources := make([]cutoverFenceSource, len(receipt.Sources))
	var total int64
	unintended := false
	seen := make(map[[2]uint64]bool)
	for i, source := range receipt.Sources {
		sources[i].Path = source.Files[0].Path
		if !filepath.IsAbs(sources[i].Path) || filepath.Clean(sources[i].Path) != sources[i].Path || len(sources[i].Path) > 4096 ||
			source.Parent.Path != filepath.Dir(sources[i].Path) || !source.Parent.Present || source.Parent.File != (cutoverFile{}) || !source.Files[0].Present {
			return nil, errCutoverFenceUnsafe
		}
		for j, suffix := range []string{"", "-wal", "-shm"} {
			node := source.Files[j]
			if node.Path != sources[i].Path+suffix || node.Present != node.File.Present ||
				node.OriginalFlags & ^cutoverAllowedOriginalFlags != 0 || node.File.Bytes < 0 || node.File.Bytes > cutoverMaxSourceBytes ||
				!node.Present && (node.Device != 0 || node.Inode != 0 || node.OriginalFlags != 0 || node.File != (cutoverFile{})) {
				return nil, errCutoverFenceUnsafe
			}
			if node.Present && (node.Device != source.Parent.Device || node.Inode == 0 ||
				len(node.File.SHA256) != 64 || strings.Trim(node.File.SHA256, "0123456789abcdef") != "") {
				return nil, errCutoverFenceUnsafe
			}
			total += node.File.Bytes
			if total > cutoverMaxSourceBytes {
				return nil, errCutoverFenceUnsafe
			}
			sources[i].Files[j] = node.File
		}
		if source.Parent.Inode == 0 || source.Parent.OriginalFlags & ^cutoverAllowedOriginalFlags != 0 {
			return nil, errCutoverFenceUnsafe
		}
		for object := 0; object < 4; object++ {
			present := object == 0 || source.Files[object-1].Present
			freeze, intent, done := source.FreezeIntent[object], source.RollbackIntent[object], source.RollbackDone[object]
			if !present && (freeze || intent || done) || done && !intent || intent && (!freeze || !receipt.RollbackStarted) ||
				receipt.RollbackComplete && freeze && !done {
				return nil, errCutoverFenceUnsafe
			}
			if present {
				node := source.Parent
				if object != 0 {
					node = source.Files[object-1]
				}
				identity := [2]uint64{node.Device, node.Inode}
				if seen[identity] {
					return nil, errCutoverFenceUnsafe
				}
				seen[identity] = true
				if freeze && unintended {
					return nil, errCutoverFenceUnsafe
				}
				unintended = unintended || !freeze
			}
			if object > 0 && source.RollbackIntent[0] && freeze && !done {
				return nil, errCutoverFenceUnsafe
			}
		}
	}
	if receipt.RollbackComplete && !receipt.RollbackStarted {
		return nil, errCutoverFenceUnsafe
	}
	return sources, nil
}

func openCutoverFenceReceipt(ctx context.Context, receipt cutoverFenceReceipt) (*cutoverFenceSession, error) {
	sources, err := validateCutoverFenceReceipt(receipt)
	if err != nil || receipt.RollbackStarted {
		return nil, errCutoverFenceUnsafe
	}
	s := &cutoverFenceSession{receipt: cutoverFenceReceipt{Format: cutoverFenceFormat}}
	if err = s.openSources(ctx, sources, false); err != nil {
		s.close()
		return nil, err
	}
	for _, h := range s.handles {
		original := receipt.Sources[h.source].Parent
		if h.object != 0 {
			original = receipt.Sources[h.source].Files[h.object-1]
		}
		actual := s.node(h)
		if actual.Device != original.Device || actual.Inode != original.Inode ||
			actual.OriginalFlags != original.OriginalFlags && actual.OriginalFlags != original.OriginalFlags|cutoverImmutable {
			s.close()
			return nil, errCutoverFenceUnsafe
		}
	}
	s.receipt = cloneCutoverFenceReceipt(receipt)
	return s, nil
}

// Restart verification uses the durable manifest and immutable flags, without
// depending on a process lock or surviving lease. Complete is not trusted.
func verifyCutoverFence(ctx context.Context, receipt cutoverFenceReceipt) error {
	ctx, done, err := beginCutoverFence(ctx)
	if err != nil {
		return err
	}
	defer done()
	return verifyCutoverFenceWithinSlot(ctx, receipt)
}

// The caller already owns the process-wide cutover fence slot and bounds ctx.
// This check acquires no leases and must not try to acquire the slot again.
func verifyCutoverFenceWithinSlot(ctx context.Context, receipt cutoverFenceReceipt) error {
	s, err := openCutoverFenceReceipt(ctx, receipt)
	if err != nil {
		return err
	}
	defer s.close()
	return s.check(ctx, true)
}

func rollbackCutoverFence(ctx context.Context, receipt cutoverFenceReceipt, authorize cutoverFenceRollbackAuthorization, journal cutoverFenceJournal) error {
	ctx, done, err := beginCutoverFence(ctx)
	if err != nil {
		return err
	}
	defer done()
	if authorize == nil || journal == nil {
		return errCutoverFenceJournal
	}
	if err = cutoverFenceCapability(); err != nil {
		return err
	}
	if _, err = validateCutoverFenceReceipt(receipt); err != nil {
		return err
	}
	if err = authorize(ctx, cloneCutoverFenceReceipt(receipt)); err != nil {
		return errCutoverFenceJournal
	}
	s := &cutoverFenceSession{receipt: cloneCutoverFenceReceipt(receipt)}
	defer s.close()
	// Inspect ALL objects that might still carry our immutable flag before
	// changing any. Never-frozen or durably released objects are not opened:
	// old clients may already have written, deleted or recreated those files.
	if err = s.openRollback(ctx); err != nil {
		return err
	}
	if !s.receipt.RollbackStarted {
		s.receipt.RollbackStarted = true
		if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "rollback_started", Receipt: s.receipt}); err != nil {
			return err
		}
	}
	// Each cleared file can become writable immediately. Persisted per-object
	// intent/done records make that partial source authority explicit. The
	// parent is last so its release cannot invalidate unresolved file paths.
	for i := len(s.handles) - 1; i >= 0; i-- {
		h := s.handles[i]
		node := s.node(h)
		if !s.receipt.Sources[h.source].RollbackIntent[h.object] {
			s.receipt.Sources[h.source].RollbackIntent[h.object] = true
			if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "rollback_intent", Receipt: s.receipt, Source: h.source, Object: h.object, Flags: node.OriginalFlags}); err != nil {
				return err
			}
		}
		actual, statErr := cutoverFenceStatIdentity(h.file, h.object == 0, true)
		if statErr != nil || actual.Device != node.Device || actual.Inode != node.Inode ||
			actual.OriginalFlags != node.OriginalFlags && actual.OriginalFlags != node.OriginalFlags|cutoverImmutable {
			return errCutoverFenceUnsafe
		}
		if actual.OriginalFlags != node.OriginalFlags {
			if unix.IoctlSetPointerInt(int(h.file.Fd()), unix.FS_IOC_SETFLAGS, node.OriginalFlags) != nil || h.file.Sync() != nil {
				return errCutoverFenceUnsafe
			}
		}
		s.receipt.Sources[h.source].RollbackDone[h.object] = true
		if err = recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "rollback_done", Receipt: s.receipt, Source: h.source, Object: h.object, Flags: node.OriginalFlags}); err != nil {
			return err
		}
	}
	s.receipt.RollbackComplete = true
	return recordCutoverFence(ctx, journal, cutoverFenceEvent{Kind: "rolled_back", Receipt: s.receipt})
}

func (s *cutoverFenceSession) openRollback(ctx context.Context) error {
	seen := make(map[[2]uint64]bool)
	for i, source := range s.receipt.Sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !source.FreezeIntent[0] || source.RollbackDone[0] {
			continue
		}
		parent, err := cutoverFenceOpenParent(source.Parent.Path)
		if err != nil {
			return err
		}
		s.handles = append(s.handles, cutoverFenceHandle{file: parent, source: i})
		if err = cutoverFenceExt4(parent); err != nil {
			return err
		}
		for object := 0; object < 4; object++ {
			if !source.FreezeIntent[object] || source.RollbackDone[object] {
				continue
			}
			file, node := parent, source.Parent
			if object != 0 {
				node = source.Files[object-1]
				fd, openErr := unix.Openat2(int(parent.Fd()), filepath.Base(node.Path), &unix.OpenHow{
					Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOATIME | unix.O_NONBLOCK,
					Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
				})
				if openErr != nil {
					return errCutoverFenceUnsafe
				}
				file = os.NewFile(uintptr(fd), node.Path)
				s.handles = append(s.handles, cutoverFenceHandle{file: file, source: i, object: object})
			}
			actual, statErr := cutoverFenceStatIdentity(file, object == 0, true)
			identity := [2]uint64{actual.Device, actual.Inode}
			if statErr != nil || actual.Device != node.Device || actual.Inode != node.Inode || seen[identity] ||
				actual.OriginalFlags != node.OriginalFlags && actual.OriginalFlags != node.OriginalFlags|cutoverImmutable {
				return errCutoverFenceUnsafe
			}
			seen[identity] = true
			// A durable set_intent can precede a failed ioctl or process exit;
			// the original flag value therefore does not imply original bytes.
			// Similarly a rollback_intent can outlive a successful flag clear.
			if object != 0 && actual.OriginalFlags&cutoverImmutable != 0 {
				if err = cutoverFenceHash(ctx, file, node.File); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
