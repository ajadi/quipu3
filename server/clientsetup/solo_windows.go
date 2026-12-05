package clientsetup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/store"
	"golang.org/x/sys/windows"
)

const soloName = "quipu3"
const soloMarker = "<!-- Quipu Solo user instructions"

// SoloRegister registers the chosen client for this Windows user. Callers supply
// the verified Solo launcher/argv and generated instructions for the same binding.
// A Codex readback verifies registration; Claude's readback also checks MCP health.
func SoloRegister(kind, bridge string, args []string, instructions string) (string, error) {
	if kind != "claude" && kind != "codex" || !soloLocalPath(bridge) || !utf8.ValidString(instructions) ||
		strings.TrimSpace(instructions) == "" || strings.Contains(instructions, soloMarker) ||
		len(instructions) > 32<<10 || !soloArguments(args) {
		return "error", fail("E_SOLO_ARGUMENTS")
	}
	exe := soloFindClient(kind)
	if exe == "" {
		return "not-found", nil
	}
	c, err := soloProfile(kind, exe)
	if err != nil {
		return "error", err
	}
	state := filepath.Join(filepath.Dir(c.Instruction), ".quipu-solo-setup", kind)
	if store.EnsureLocalPrivateDir(state) != nil {
		return "error", fail("E_SOLO_PROFILE")
	}
	unlock, err := lockSetup(state)
	if err != nil {
		return "error", err
	}
	defer unlock()
	return soloApply(context.Background(), c, state, soloTarget{Bridge: bridge, Args: args, Guide: strings.TrimRight(instructions, "\r\n")})
}

func soloArguments(args []string) bool {
	return len(args) == 3 && args[0] == "solo-serve" && (args[1] == "--data-dir" || args[1] == "--project") && soloLocalPath(args[2]) ||
		len(args) == 4 && args[0] == "connect" && args[1] == "serve" && args[2] == "--connection-file" && soloLocalPath(args[3])
}

func soloLocalPath(path string) bool {
	return filepath.IsAbs(path) && !strings.HasPrefix(filepath.Clean(path), `\\`) && !strings.ContainsAny(path, "\x00\r\n")
}

func soloFindClient(kind string) string {
	if exe, err := exec.LookPath(kind + ".exe"); err == nil && soloLocalPath(exe) {
		return exe
	}
	home, _ := os.UserHomeDir()
	var candidates []string
	add := func(base string, parts ...string) {
		if soloLocalPath(base) {
			candidates = append(candidates, filepath.Join(append([]string{base}, parts...)...))
		}
	}
	if kind == "codex" {
		add(os.Getenv("CODEX_ELECTRON_RESOURCES_PATH"), "codex.exe")
		if local := os.Getenv("LOCALAPPDATA"); soloLocalPath(local) {
			desktop, _ := filepath.Glob(filepath.Join(local, "OpenAI", "Codex", "bin", "*", "codex.exe"))
			if len(desktop) == 1 {
				candidates = append(candidates, desktop[0])
			}
		}
		matches, _ := filepath.Glob(filepath.Join(home, ".vscode", "extensions", "openai.chatgpt-*-win32-x64", "bin", "windows-x86_64", "codex.exe"))
		slices.Reverse(matches)
		candidates = append(candidates, matches...)
	} else {
		add(home, ".local", "bin", "claude.exe")
	}
	// npm shims can interpret shell metacharacters. Only run the packaged
	// native binary next to a resolved shim, or in the user's standard prefix.
	prefixes := []string{filepath.Join(os.Getenv("APPDATA"), "npm")}
	if shim, err := exec.LookPath(kind + ".cmd"); err == nil && soloLocalPath(shim) {
		prefixes = append([]string{filepath.Dir(shim)}, prefixes...)
	}
	for _, prefix := range prefixes {
		if kind == "claude" {
			add(prefix, "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe")
		} else {
			const target = "x86_64-pc-windows-msvc"
			add(prefix, "node_modules", "@openai", "codex", "node_modules", "@openai", "codex-win32-x64", "vendor", target, "codex", "codex.exe")
			add(prefix, "node_modules", "@openai", "codex", "vendor", target, "codex", "codex.exe")
		}
	}
	for _, path := range candidates {
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() && soloLocalPath(path) {
			return path
		}
	}
	return ""
}

// A real CODEX_HOME or CLAUDE_CONFIG_DIR may live outside USERPROFILE.
// Check existing ancestors even for an absent file (an ancestor may be a junction).
func soloProfile(kind, exe string) (Entry, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Entry{}, fail("E_SOLO_PROFILE")
	}
	base := os.Getenv("CODEX_HOME")
	if base == "" {
		base = filepath.Join(home, ".codex")
	}
	c := Entry{Kind: kind, Executable: exe, Config: filepath.Join(base, "config.toml"), Instruction: filepath.Join(base, "AGENTS.md")}
	if kind == "claude" {
		base = os.Getenv("CLAUDE_CONFIG_DIR")
		if base == "" {
			base = filepath.Join(home, ".claude")
			c.Config = filepath.Join(home, ".claude.json")
		} else {
			c.Config = filepath.Join(base, ".claude.json")
		}
		c.Instruction = filepath.Join(base, "CLAUDE.md")
	}
	for _, path := range []string{c.Config, c.Instruction} {
		if !soloLocalPath(path) {
			return c, fail("E_SOLO_PROFILE")
		}
		for p := path; ; p = filepath.Dir(p) {
			ptr, err := windows.UTF16PtrFromString(p)
			if err != nil {
				return c, fail("E_SOLO_PROFILE")
			}
			attrs, err := windows.GetFileAttributes(ptr)
			if err != nil && !os.IsNotExist(err) || err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return c, fail("E_SOLO_PROFILE")
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return c, nil
}
