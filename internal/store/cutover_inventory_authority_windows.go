//go:build windows

package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ajadi/quipu3/internal/scopepolicy"
	"golang.org/x/sys/windows"
)

type cutoverWindowsSourceIdentity struct {
	Spec      cutoverInventorySourceSpec
	Ancestors []cutoverWindowsIdentity
	Files     [3]cutoverWindowsIdentity
}

type cutoverWindowsSourceHandle struct {
	identity    cutoverWindowsSourceIdentity
	parent      *cutoverWindowsDirectory
	files, data [3]*os.File
}

func (h *cutoverWindowsSourceHandle) closeData() {
	for i, file := range h.data {
		if file != nil {
			file.Close()
			h.data[i] = nil
		}
	}
}

func (h *cutoverWindowsSourceHandle) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.parent.check() != nil {
		return errCutoverAuthority
	}
	journal, err := cutoverWindowsChild(h.parent.parent(), filepath.Base(h.identity.Spec.Path)+"-journal", false)
	if journal != nil {
		journal.Close()
	}
	if err != windows.STATUS_OBJECT_NAME_NOT_FOUND {
		return errCutoverAuthority
	}
	for i, suffix := range []string{"", "-wal", "-shm"} {
		current, err := cutoverWindowsChild(h.parent.parent(), filepath.Base(h.identity.Spec.Path)+suffix, false)
		if err == windows.STATUS_OBJECT_NAME_NOT_FOUND && !h.identity.Files[i].Present {
			continue
		}
		if err != nil {
			return errCutoverAuthority
		}
		actual, err := cutoverWindowsStat(current, h.parent.principal, false, true)
		current.Close()
		if err != nil || actual != h.identity.Files[i] || h.files[i] == nil {
			return errCutoverAuthority
		}
		actual, err = cutoverWindowsStat(h.files[i], h.parent.principal, false, true)
		if err != nil || actual != h.identity.Files[i] {
			return errCutoverAuthority
		}
		if h.data[i] != nil {
			actual, err = cutoverWindowsStat(h.data[i], h.parent.principal, false, true)
			if err != nil || actual != h.identity.Files[i] {
				return errCutoverAuthority
			}
		}
	}
	return nil
}

func (h *cutoverWindowsSourceHandle) read(ctx context.Context, i int) ([]byte, cutoverFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, cutoverFile{}, err
	}
	if !h.identity.Files[i].Present {
		return nil, cutoverFile{}, nil
	}
	if h.data[i] == nil {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	expected := h.identity.Files[i]
	actual, err := cutoverWindowsStat(h.data[i], h.parent.principal, false, true)
	if err != nil || actual != expected {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	raw, err := io.ReadAll(io.NewSectionReader(h.data[i], 0, expected.Size+1))
	if err != nil || int64(len(raw)) != expected.Size {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	actual, err = cutoverWindowsStat(h.data[i], h.parent.principal, false, true)
	if err != nil || actual != expected {
		return nil, cutoverFile{}, errCutoverAuthority
	}
	return raw, cutoverFile{Present: true, Bytes: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}, ctx.Err()
}

func (h *cutoverWindowsSourceHandle) copy(ctx context.Context, source, destination string) ([3]cutoverFile, error) {
	var result [3]cutoverFile
	if source != h.identity.Spec.Path {
		return result, errCutoverAuthority
	}
	if err := h.check(ctx); err != nil {
		return result, err
	}
	for i, suffix := range []string{"", "-wal", "-shm"} {
		raw, receipt, err := h.read(ctx, i)
		if err != nil {
			return result, err
		}
		result[i] = receipt
		if receipt.Present && (os.WriteFile(destination+suffix, raw, 0600) != nil || secureSnapshotFile(destination+suffix) != nil) {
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

// Dry-run only. The invoking SID and privileged content/namespace actors must be
// quiescent; DACL checks exclude other writers. No source ACL or data is changed.
// Metadata handles carry no FILE_READ_DATA. Only a current grant permits the
// native read/share-read gate, acquired for every present triplet member
// before any source content is read. That gate refuses existing writers/mappings
// and remains held through the final pinned-byte comparison after all callbacks.
func prepareCutoverInventoryAuthority(ctx context.Context, spec cutoverInventoryAuthoritySpec) (*cutoverInventoryAuthorityScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	principal, err := cutoverWindowsPrincipal()
	if err != nil || validateCutoverInventoryAuthoritySpec(spec) != nil || !cutoverWindowsPath(spec.TargetPath) {
		return nil, errCutoverAuthority
	}
	spec.Sources = append([]cutoverInventorySourceSpec(nil), spec.Sources...)
	seenPaths := map[string]bool{}
	for _, path := range append([]string{spec.TargetPath}, func() []string {
		var paths []string
		for _, s := range spec.Sources {
			paths = append(paths, s.Path)
		}
		return paths
	}()...) {
		if !cutoverWindowsPath(path) {
			return nil, errCutoverAuthority
		}
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			key := strings.ToUpper(path + suffix)
			if seenPaths[key] {
				return nil, errCutoverAuthority
			}
			seenPaths[key] = true
		}
	}
	binding := struct {
		Domain, Principal, TargetCoreID, TargetPath string
		Sources                                     []cutoverWindowsSourceIdentity
	}{Domain: "quipu-cutover-inventory-authority-windows-v1", Principal: "windows:sid:" + principal, TargetCoreID: spec.TargetCoreID, TargetPath: spec.TargetPath}
	var handles []*cutoverWindowsSourceHandle
	var mu sync.Mutex
	var closing atomic.Bool
	closed := false
	closeHandles := func() {
		closed = true
		for _, h := range handles {
			h.closeData()
			for _, f := range h.files {
				if f != nil {
					f.Close()
				}
			}
			h.parent.close()
		}
	}
	complete := false
	defer func() {
		if !complete {
			closeHandles()
		}
	}()
	seen := map[cutoverWindowsID]bool{}
	var total int64
	for _, source := range spec.Sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parent, err := cutoverWindowsOpenDirectory(filepath.Dir(source.Path), principal)
		if err != nil {
			return nil, err
		}
		h := &cutoverWindowsSourceHandle{parent: parent, identity: cutoverWindowsSourceIdentity{Spec: source, Ancestors: append([]cutoverWindowsIdentity(nil), parent.identities...)}}
		handles = append(handles, h)
		for i, suffix := range []string{"", "-wal", "-shm"} {
			file, err := cutoverWindowsChild(parent.parent(), filepath.Base(source.Path)+suffix, false)
			if err == windows.STATUS_OBJECT_NAME_NOT_FOUND && i != 0 {
				continue
			}
			if err != nil {
				return nil, errCutoverAuthority
			}
			h.files[i] = file
			identity, err := cutoverWindowsStat(file, principal, false, true)
			key := cutoverWindowsID{identity.Volume, identity.FileID}
			if err != nil || identity.Volume != parent.identities[0].Volume || seen[key] || !cutoverWindowsExactPath(file, source.Path+suffix) {
				return nil, errCutoverAuthority
			}
			seen[key] = true
			h.identity.Files[i] = identity
			total += identity.Size
			if total > cutoverMaxSourceBytes {
				return nil, errCutoverAuthority
			}
		}
		if err = h.check(ctx); err != nil {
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
		if !mu.TryLock() {
			return nil, errCutoverAuthority
		}
		defer func() {
			mu.Unlock()
			if closing.Load() {
				scope.Close()
			}
		}()
		if closed || closing.Load() {
			return nil, errCutoverAuthority
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		current, err := cutoverWindowsPrincipal()
		if err != nil || current != principal {
			return nil, errCutoverAuthority
		}
		var result []*cutoverInventory
		err = withCutoverAuthority(ctx, authority, request, func(actionCtx context.Context, _ cutoverAuthorityReceipt) error {
			defer func() {
				for _, h := range handles {
					h.closeData()
				}
			}()
			if closing.Load() {
				return errCutoverAuthority
			}
			// Acquire every data handle before the first raw read. Metadata-only
			// handles alone do not participate in ordinary sharing checks.
			for _, h := range handles {
				if err := h.check(actionCtx); err != nil {
					return err
				}
				for i, file := range h.files {
					if file != nil {
						read, err := cutoverWindowsReadHandle(h.parent.parent(), file.Name(), file)
						if err != nil {
							if actionCtx.Err() != nil {
								return actionCtx.Err()
							}
							return errCutoverAuthority
						}
						h.data[i] = read
					}
				}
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
			for index, h := range handles {
				if err := h.check(actionCtx); err != nil {
					return err
				}
				for i := range h.files {
					_, receipt, err := h.read(actionCtx, i)
					if err != nil {
						return err
					}
					if receipt != result[index].Files[i] {
						return errCutoverAuthority
					}
				}
				if err := h.check(actionCtx); err != nil {
					return err
				}
			}
			current, err := cutoverWindowsPrincipal()
			if err != nil || current != principal {
				return errCutoverAuthority
			}
			return actionCtx.Err()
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
