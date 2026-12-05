package clientsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/ajadi/quipu3/server/remoteconn"
	"golang.org/x/sys/windows"
)

type soloReceipt struct {
	Version          int
	Config           string
	Current, Pending *soloTarget
}

func (s *soloReceipt) save(path string, previous []byte) ([]byte, error) {
	b, err := json.Marshal(s)
	if err != nil || remoteconn.WriteMetadata(path, b, previous) != nil {
		return nil, fail("E_SOLO_RECEIPT")
	}
	return b, nil
}

func soloApply(ctx context.Context, c Entry, dir string, want soloTarget) (string, error) {
	leftovers, err := os.ReadDir(dir)
	if err != nil {
		return "error", fail("E_SOLO_RECEIPT")
	}
	for _, item := range leftovers {
		if strings.HasPrefix(item.Name(), "recovery-") {
			return "error", fail("E_SOLO_RECOVERY_BACKUP")
		}
	}
	path := filepath.Join(dir, "registration.json")
	prior, err := read(path)
	if err != nil {
		return "error", fail("E_SOLO_RECEIPT")
	}
	r := soloReceipt{Version: 1, Config: c.Config}
	if prior != nil {
		secure, err := remoteconn.SecureRead(path, 2<<20)
		if err != nil || !bytes.Equal(secure, prior) || json.Unmarshal(prior, &r) != nil || r.Version != 1 || r.Config != c.Config {
			return "error", fail("E_SOLO_RECEIPT")
		}
	}
	want.GuidePath = c.Instruction
	if c.Kind == "codex" {
		override := filepath.Join(filepath.Dir(c.Instruction), "AGENTS.override.md")
		b, err := read(override)
		if err != nil {
			return "error", fail("E_SOLO_GUIDE_CONFLICT")
		}
		if len(bytes.TrimSpace(b)) > 0 {
			want.GuidePath = override
		}
	}
	if r.Pending != nil && !r.Pending.sameSelection(&want) {
		return "error", fail("E_SOLO_PENDING_RETRY")
	}
	cfg, err := read(c.Config)
	if err != nil {
		return "error", fail("E_SOLO_PROFILE")
	}
	seen, err := soloProbe(ctx, c, cfg, dir, true, &want)
	if err != nil {
		return "error", err
	}
	priorTarget := r.Current
	resumingNew := r.Pending != nil && seen.fingerprint == r.Pending.Fingerprint && seen.matches
	if priorTarget != nil {
		if priorTarget.GuidePath != want.GuidePath {
			return "error", fail("E_SOLO_GUIDE_CONFLICT")
		}
		if !resumingNew && (seen.fingerprint != priorTarget.Fingerprint || seen.fingerprint == "") {
			return "error", fail("E_SOLO_ENTRY_CONFLICT")
		}
		if !resumingNew && c.Kind == "codex" && priorTarget.Owned && bytes.Count(cfg, soloStanza(priorTarget)) != 1 {
			return "error", fail("E_SOLO_ENTRY_CONFLICT")
		}
	}
	if seen.fingerprint != "" && !seen.matches && (priorTarget == nil || !priorTarget.Owned) {
		return "error", fail("E_SOLO_ENTRY_CONFLICT")
	}
	if r.Pending != nil && priorTarget == nil && seen.fingerprint != "" && !resumingNew {
		return "error", fail("E_SOLO_ENTRY_CONFLICT")
	}
	guide, err := read(want.GuidePath)
	if err != nil {
		return "error", fail("E_SOLO_GUIDE_CONFLICT")
	}
	updatedGuide, err := soloGuideChange(guide, priorTarget, &want)
	if err != nil {
		return "error", err
	}
	want.Owned = seen.fingerprint == "" || priorTarget != nil && priorTarget.Owned
	if r.Pending != nil {
		want.Owned = r.Pending.Owned
	}
	var updatedConfig []byte
	if !seen.matches {
		updatedConfig, seen, err = soloNextConfig(ctx, c, cfg, dir, priorTarget, &want)
		if err != nil {
			return "error", err
		}
	}
	want.Fingerprint = seen.fingerprint
	if r.Pending != nil && r.Pending.Fingerprint != want.Fingerprint {
		return "error", fail("E_SOLO_ENTRY_CONFLICT")
	}
	if r.Pending == nil && (!priorTarget.sameSelection(&want) || updatedGuide != nil || updatedConfig != nil) {
		r.Pending = &want
		prior, err = r.save(path, prior)
		if err != nil {
			return "error", err
		}
		if err = checkpoint("solo.intent"); err != nil {
			return "error", err
		}
	}
	if updatedConfig != nil {
		if err = soloReplace(dir, c.Config, cfg, updatedConfig); err != nil {
			return "error", err
		}
		if err = checkpoint("solo.config"); err != nil {
			return "error", err
		}
	}
	if updatedGuide != nil {
		if err = soloReplace(dir, want.GuidePath, guide, updatedGuide); err != nil {
			// A pre-publication guide conflict leaves its bytes intact. Undo only
			// the config published by this call if that exact image still exists.
			// Ambiguous swaps retain the pending receipt and recovery files.
			if updatedConfig != nil && Code(err) == "E_SOLO_PROFILE_CHANGED" {
				if undo := soloUndoConfig(dir, c.Config, updatedConfig, cfg); undo != nil {
					return "error", undo
				}
				r.Pending = nil
				if _, undo := r.save(path, prior); undo != nil {
					return "error", undo
				}
			}
			return "error", err
		}
		if err = checkpoint("solo.guide"); err != nil {
			return "error", err
		}
	}
	finalCfg, err := read(c.Config)
	if err != nil {
		return "error", fail("E_SOLO_READBACK")
	}
	final, err := soloProbe(ctx, c, finalCfg, dir, true, &want)
	if err != nil || !final.matches || final.fingerprint != want.Fingerprint {
		return "error", fail("E_SOLO_READBACK")
	}
	finalGuide, err := read(want.GuidePath)
	if err != nil || bytes.Count(finalGuide, soloBlock(&want)) != 1 || bytes.Count(finalGuide, []byte(soloMarker)) != 2 {
		return "error", fail("E_SOLO_GUIDE_CHANGED")
	}
	if r.Pending != nil {
		r.Current = &want
		r.Pending = nil
		if _, err = r.save(path, prior); err != nil {
			return "error", err
		}
	}
	if c.Kind == "claude" && soloClaudeConnected(ctx, c, dir, &want) {
		return "connected", nil
	}
	// Codex mcp get verifies effective configuration, without starting a server.
	return "prepared", nil
}

func soloBlock(t *soloTarget) []byte {
	return []byte("\n\n" + soloMarker + " BEGIN -->\n" + t.Guide + "\n" + soloMarker + " END -->\n")
}

func soloGuideChange(b []byte, old, want *soloTarget) ([]byte, error) {
	if !utf8.Valid(b) || bytes.ContainsRune(b, 0) {
		return nil, fail("E_SOLO_GUIDE_CONFLICT")
	}
	next := soloBlock(want)
	switch bytes.Count(b, []byte(soloMarker)) {
	case 0:
		if old == nil {
			return append(bytes.Clone(b), next...), nil
		}
	case 2:
		if bytes.Count(b, next) == 1 {
			return nil, nil
		}
		if old != nil && bytes.Count(b, soloBlock(old)) == 1 {
			return bytes.Replace(b, soloBlock(old), next, 1), nil
		}
	}
	return nil, fail("E_SOLO_GUIDE_CONFLICT")
}

func soloClaudeConnected(ctx context.Context, c Entry, dir string, want *soloTarget) bool {
	out, _, code, err := command(ctx, dir, c.Executable, "mcp", "get", soloName)
	if err != nil || code != 0 {
		return false
	}
	var scoped, connected, commandOK, argsOK bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		scoped = scoped || strings.HasPrefix(line, "Scope: User config")
		connected = connected || strings.HasPrefix(line, "Status:") && strings.HasSuffix(line, " Connected")
		commandOK = commandOK || strings.EqualFold(line, "Command: "+want.Bridge)
		argsOK = argsOK || line == "Args: "+strings.Join(want.Args, " ")
	}
	return scoped && connected && commandOK && argsOK
}

var soloReplaceFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

func soloSwap(path, replacement, backup string) bool {
	p, e1 := windows.UTF16PtrFromString(path)
	n, e2 := windows.UTF16PtrFromString(replacement)
	b, e3 := windows.UTF16PtrFromString(backup)
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	ok, _, _ := soloReplaceFile.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(b)), 0, 0, 0)
	return ok != 0
}

// ReplaceFileW captures the file actually displaced, including an external
// edit between preflight and publication. Leave recovery files in the private
// profile state on any uncertain outcome. Never restore an entire stale profile.
func soloReplace(dir, path string, before, after []byte) error {
	if before == nil {
		if remoteconn.WriteMetadata(path, after, nil) != nil {
			return fail("E_SOLO_PROFILE_CHANGED")
		}
		return nil
	}
	actual, err := read(path)
	if err != nil || !bytes.Equal(actual, before) {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	work, err := os.MkdirTemp(dir, "recovery-")
	if err != nil {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	next := filepath.Join(work, "new")
	backup := filepath.Join(work, filepath.Base(path)+".before")
	if remoteconn.WriteMetadata(next, after, nil) != nil {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	if err = checkpoint("solo.before-replace"); err != nil {
		return err
	}
	if !soloSwap(path, next, backup) {
		return fail("E_SOLO_RECOVERY_BACKUP")
	}
	if err = checkpoint("solo.after-replace"); err != nil {
		return err
	}
	displaced, err := read(backup)
	if err != nil || !bytes.Equal(displaced, before) {
		// Restore the intervening version only if our published bytes still
		// occupy the destination. A second concurrent edit is also retained.
		current, e := read(path)
		if e == nil && bytes.Equal(current, after) {
			_ = soloSwap(path, backup, filepath.Join(work, filepath.Base(path)+".intervening"))
		}
		return fail("E_SOLO_RECOVERY_BACKUP")
	}
	if err = os.RemoveAll(work); err != nil {
		return fail("E_SOLO_RECOVERY_BACKUP")
	}
	return nil
}

func soloUndoConfig(dir, path string, published, previous []byte) error {
	if previous != nil {
		return soloReplace(dir, path, published, previous)
	}
	// A new user config must return to absence. Lock the actual file against
	// writes/renames, compare its bytes, and delete by the very same handle.
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	f := os.NewFile(uintptr(handle), path)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(len(published))+1))
	if err != nil || !bytes.Equal(b, published) {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	remove := byte(1)
	if windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &remove, 1) != nil {
		return fail("E_SOLO_PROFILE_CHANGED")
	}
	return nil
}
