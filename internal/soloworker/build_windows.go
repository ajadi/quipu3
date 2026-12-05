//go:build windows

package soloworker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/windows"
)

const workerBuildRecipe = "quipu-solo-integrity-windows-v1"

func verifyWorkerBuild(ctx context.Context, cfg Config) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fail := func() error { return domain.Fail("not_available", "trusted integrity worker build unavailable") }
	p := cfg.BuildProof
	if p == nil || !validBuildDigest(p.ReceiptSHA256) || !validBuildDigest(p.WorkerSHA256) {
		return nil, fail()
	}
	data, err := readBuildFile(ctx, p.ReceiptPath, 256<<10)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fail()
	}
	digest := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), p.ReceiptSHA256) {
		return nil, fail()
	}
	var receipt struct {
		Version          int               `json:"version"`
		Recipe           string            `json:"recipe"`
		Go               string            `json:"go"`
		WorkerSHA256     string            `json:"workerSHA256"`
		Flags            []string          `json:"flags"`
		OriginalRuntime  map[string]string `json:"originalRuntime"`
		PatchedRuntime   map[string]string `json:"patchedRuntime"`
		RuntimeHardening []string          `json:"runtimeHardening"`
	}
	if json.Unmarshal(data, &receipt) != nil || receipt.Version != 1 || receipt.Recipe != workerBuildRecipe || receipt.Go != "go1.27.1 windows/amd64" || !strings.EqualFold(receipt.WorkerSHA256, p.WorkerSHA256) {
		return nil, fail()
	}
	if len(receipt.Flags) != 3 || receipt.Flags[0] != "-trimpath" || receipt.Flags[1] != "-tags" || receipt.Flags[2] != "sqlite_fts5,sqlite_preupdate_hook" {
		return nil, fail()
	}
	if len(receipt.RuntimeHardening) != 3 || receipt.RuntimeHardening[0] != "commit-failfast-except-invalid-address" || receipt.RuntimeHardening[1] != "allocation-failfast" || receipt.RuntimeHardening[2] != "thread-failfast" {
		return nil, fail()
	}
	for name, pins := range map[string][2]string{
		"mem_windows.go": {"1F915E8B6034C4815FCD52BA9E878808A66F81DD196A29D4ACF8E202AC124837", "1F209E990A7E624BF326D560453C0EDD7243F20052F744E7575A6F41E0122324"},
		"os_windows.go":  {"E89FC1C8927F8A8BF0FFD862709A7CED6D751D221792329C0D75BB5616CB009D", "EF6E303C8CCEA02634C7ADD4F2FE47397A8C6F57B50B217AE4ACF4B52CD45315"},
	} {
		patched := receipt.PatchedRuntime[name]
		if !strings.EqualFold(receipt.OriginalRuntime[name], pins[0]) || !strings.EqualFold(patched, pins[1]) {
			return nil, fail()
		}
	}
	workerFile, releaseImage, err := openPinnedWorker(cfg.Executable)
	if err != nil {
		return nil, fail()
	}
	accepted := false
	defer func() {
		if !accepted {
			releaseImage()
		}
	}()
	workerDigest, err := hashBuildFile(ctx, workerFile)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fail()
	}
	if !strings.EqualFold(workerDigest, p.WorkerSHA256) {
		return nil, fail()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	accepted = true
	return func() { releaseImage() }, nil
}

func validBuildDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func readBuildFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, os.ErrInvalid
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(resolved) != filepath.Clean(path) {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// Keep this handle alive across launch and confinement. Denying write/delete
// sharing binds the image hashed here to the path subsequently opened by Windows.
func openPinnedWorker(path string) (*os.File, func(), error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, os.ErrInvalid
	}
	// Lock the namespace from volume root to leaf before inspecting the image.
	// OPEN_REPARSE_POINT inspects each component itself rather than its target.
	var handles []windows.Handle
	release := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			windows.CloseHandle(handles[i])
		}
	}
	fail := func(err error) (*os.File, func(), error) { release(); return nil, nil, err }
	dir := filepath.Dir(path)
	var parents []string
	for {
		parents = append(parents, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	for i := len(parents) - 1; i >= 0; i-- {
		name, err := windows.UTF16PtrFromString(parents[i])
		if err != nil {
			return fail(err)
		}
		h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return fail(err)
		}
		handles = append(handles, h)
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			return fail(err)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fail(os.ErrInvalid)
		}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fail(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fail(err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		windows.CloseHandle(handle)
		return fail(err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(handle)
		return fail(os.ErrInvalid)
	}
	f := os.NewFile(uintptr(handle), path)
	return f, func() { f.Close(); release() }, nil
}

func hashBuildFile(ctx context.Context, f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128<<20 {
		return "", os.ErrInvalid
	}
	h := sha256.New()
	buffer := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buffer)
		total += int64(n)
		if total > 128<<20 {
			return "", os.ErrInvalid
		}
		_, _ = h.Write(buffer[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
