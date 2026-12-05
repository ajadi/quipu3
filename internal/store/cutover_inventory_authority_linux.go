//go:build linux && amd64

package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/scopepolicy"
	"golang.org/x/sys/unix"
)

type cutoverInventorySourceHandle struct {
	identity cutoverInventorySourceIdentity
	parent   *os.File
	files    [3]*os.File
}

func cutoverInventoryStat(file *os.File, directory bool) (cutoverInventoryFileIdentity, error) {
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || directory && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0) ||
		!directory && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size < 0 || st.Size > cutoverMaxSourceBytes) {
		return cutoverInventoryFileIdentity{}, errCutoverAuthority
	}
	i := cutoverInventoryFileIdentity{Present: true, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}
	if !directory {
		i.Size = st.Size
		i.ModifiedSeconds, i.ModifiedNanoseconds = st.Mtim.Sec, st.Mtim.Nsec
		i.ChangedSeconds, i.ChangedNanoseconds = st.Ctim.Sec, st.Ctim.Nsec
	}
	return i, nil
}

func cutoverInventoryOpen(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOATIME | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (h *cutoverInventorySourceHandle) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, err := cutoverFenceOpenParent(filepath.Dir(h.identity.Spec.Path))
	if err != nil {
		return errCutoverAuthority
	}
	defer parent.Close()
	actual, err := cutoverInventoryStat(parent, true)
	if err != nil || actual != h.identity.Parent {
		return errCutoverAuthority
	}
	var journal unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), filepath.Base(h.identity.Spec.Path)+"-journal", &journal, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return errCutoverAuthority
	}
	for i, suffix := range []string{"", "-wal", "-shm"} {
		current, err := cutoverInventoryOpen(parent, filepath.Base(h.identity.Spec.Path)+suffix)
		if err == unix.ENOENT && !h.identity.Files[i].Present {
			continue
		}
		if err != nil {
			return errCutoverAuthority
		}
		actual, err = cutoverInventoryStat(current, false)
		current.Close()
		if err != nil || actual != h.identity.Files[i] || h.files[i] == nil {
			return errCutoverAuthority
		}
		actual, err = cutoverInventoryStat(h.files[i], false)
		if err != nil || actual != h.identity.Files[i] {
			return errCutoverAuthority
		}
	}
	return nil
}

func (h *cutoverInventorySourceHandle) read(ctx context.Context, i int) ([]byte, cutoverFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, cutoverFile{}, err
	}
	if h.files[i] == nil {
		return nil, cutoverFile{}, nil
	}
	expected := h.identity.Files[i]
	actual, err := cutoverInventoryStat(h.files[i], false)
	if err != nil || actual != expected {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	data, err := io.ReadAll(io.NewSectionReader(h.files[i], 0, expected.Size+1))
	if err != nil || int64(len(data)) != expected.Size {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	actual, err = cutoverInventoryStat(h.files[i], false)
	if err != nil || actual != expected {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	return data, cutoverFile{Present: true, Bytes: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}, ctx.Err()
}

func (h *cutoverInventorySourceHandle) copy(ctx context.Context, source, destination string) ([3]cutoverFile, error) {
	var result [3]cutoverFile
	if source != h.identity.Spec.Path {
		return result, errCutoverAuthority
	}
	if err := h.check(ctx); err != nil {
		return result, err
	}

	for i, suffix := range []string{"", "-wal", "-shm"} {
		data, receipt, err := h.read(ctx, i)
		if err != nil {
			return result, err
		}
		result[i] = receipt
		if !receipt.Present {
			continue
		}
		if os.WriteFile(destination+suffix, data, 0600) != nil || secureSnapshotFile(destination+suffix) != nil {
			return result, cutoverReadError()
		}
	}
	for i := range h.files {
		_, receipt, err := h.read(ctx, i)
		if err != nil {
			return result, err
		}
		if receipt != result[i] {
			return result, errCutoverAuthority
		}
	}
	return result, h.check(ctx)
}

func prepareCutoverInventoryAuthority(ctx context.Context, spec cutoverInventoryAuthoritySpec) (*cutoverInventoryAuthorityScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 || validateCutoverInventoryAuthoritySpec(spec) != nil {
		return nil, errCutoverAuthority
	}
	// Freeze before retaining anything. Only metadata syscalls occur until a
	// current administrator-issued inventory grant enters the Inspect callback.
	spec.Sources = append([]cutoverInventorySourceSpec(nil), spec.Sources...)
	binding := cutoverInventoryAuthorityBinding{Domain: "quipu-cutover-inventory-authority-v1", TargetCoreID: spec.TargetCoreID, TargetPath: spec.TargetPath}
	var handles []*cutoverInventorySourceHandle
	var mu sync.Mutex
	var closing atomic.Bool
	closed := false
	closeHandles := func() {
		closed = true
		for _, h := range handles {
			for _, file := range h.files {
				if file != nil {
					file.Close()
				}
			}
			if h.parent != nil {
				h.parent.Close()
			}
		}
	}
	complete := false
	defer func() {
		if !complete {
			closeHandles()
		}
	}()
	seen := map[[2]uint64]bool{}
	var total int64
	for _, source := range spec.Sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parent, err := cutoverFenceOpenParent(filepath.Dir(source.Path))
		if err != nil {
			return nil, errCutoverAuthority
		}
		h := &cutoverInventorySourceHandle{parent: parent, identity: cutoverInventorySourceIdentity{Spec: source}}
		handles = append(handles, h)
		h.identity.Parent, err = cutoverInventoryStat(parent, true)
		if err != nil {
			return nil, err
		}
		for i, suffix := range []string{"", "-wal", "-shm"} {
			file, err := cutoverInventoryOpen(parent, filepath.Base(source.Path)+suffix)
			if err == unix.ENOENT && i != 0 {
				continue
			}
			if err != nil {
				return nil, errCutoverAuthority
			}
			h.files[i] = file
			identity, err := cutoverInventoryStat(file, false)
			key := [2]uint64{identity.Device, identity.Inode}
			if err != nil || identity.Device != h.identity.Parent.Device || seen[key] {
				return nil, errCutoverAuthority
			}
			seen[key] = true
			h.identity.Files[i] = identity
			total += identity.Size
			if total > cutoverMaxSourceBytes {
				return nil, errCutoverAuthority
			}
		}
		if err := h.check(ctx); err != nil {
			return nil, err
		}
		binding.Sources = append(binding.Sources, h.identity)
	}
	digest, err := cutoverPlanHash(binding)
	if err != nil {
		return nil, errCutoverAuthority
	}
	request := cutoverAuthorityRequest{Operation: "inventory", BindingDigest: digest}
	scope := &cutoverInventoryAuthorityScope{request: request}
	scope.close = func() {
		closing.Store(true)
		if mu.TryLock() {
			defer mu.Unlock()
			if !closed {
				closeHandles()
			}
		}
	}
	scope.inspect = func(ctx context.Context, authority cutoverAuthoritySource, admission scopepolicy.Admission) ([]*cutoverInventory, error) {
		// Private handles are synchronous and non-reentrant, like their provider.
		if !mu.TryLock() {
			return nil, errCutoverAuthority
		}
		defer func() {
			mu.Unlock()
			// Close may set closing while this callback still holds mu. Check
			// after releasing it so a failed nonblocking Close cannot be lost.
			if closing.Load() {
				scope.Close()
			}
		}()
		if closed || closing.Load() {
			return nil, errCutoverAuthority
		}
		var result []*cutoverInventory
		err := withCutoverAuthority(ctx, authority, request, func(actionCtx context.Context, _ cutoverAuthorityReceipt) error {
			if closing.Load() {
				return errCutoverAuthority
			}
			for _, h := range handles {
				if err := h.check(actionCtx); err != nil {
					return err
				}
			}
			for _, h := range handles {
				inventory, err := inspectCutoverSourceFiles(actionCtx, h.identity.Spec.Path, h.identity.Spec.SourceID, admission, h.copy)
				if err != nil {
					return err
				}
				result = append(result, inventory)
			}
			// Admission callbacks can outlive the initial copy. Dirty shared
			// mappings may change bytes without changing stat timestamps again.
			for index, h := range handles {
				if err := h.check(actionCtx); err != nil {
					return err
				}
				for file := range h.files {
					_, receipt, err := h.read(actionCtx, file)
					if err != nil {
						return err
					}
					if receipt != result[index].Files[file] {
						return errCutoverAuthority
					}
				}
				if err := h.check(actionCtx); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if closing.Load() {
			return nil, errCutoverAuthority
		}
		return result, nil
	}
	complete = true
	return scope, nil
}
