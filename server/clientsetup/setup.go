// Package clientsetup registers an on-demand stdio -> HTTPS connection. Tokens
// live in Windows-user DPAPI files, never in client config, argv or receipts.
package clientsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ajadi/quipu3/server/remoteconn"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const Name = "quipu3_remote"
const marker = "<!-- QUIPU REMOTE SETUP "

type Options struct {
	Address                                                                     string
	Port                                                                        int
	CodexAccess, ClaudeAccess, CodexExe, ClaudeExe, BridgeExe, StateDir, CAFile string
}
type Entry struct {
	Kind, Executable, Config, Instruction, Connection, EntrySHA, ConnectionSHA, Block, GrantID, Bridge string
	Created                                                                                            bool
	Phase, GuideBeforeSHA, Removal                                                                     string
}
type State struct {
	Schema, ID, Endpoint, ProjectID string
	Entries                         []Entry
	Bridge                          string
	Removing                        bool
	diskSHA                         string
}
type Result struct {
	Status               string `json:"status"`
	Code                 string `json:"code,omitempty"`
	Codex                string `json:"codex"`
	Claude               string `json:"claude"`
	LocalDatabaseCreated bool   `json:"local_database_created"`
	LocalServerStarted   bool   `json:"local_server_started"`
}

func fail(code string) error { return &safeError{code} }

type safeError struct{ code string }

func (e *safeError) Error() string { return e.code }
func Code(e error) string {
	if v, ok := e.(*safeError); ok {
		return v.code
	}
	return "E_REMOTE_SETUP"
}

func read(path string) ([]byte, error) {
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return nil, nil
	}
	return remoteconn.ReadPublic(path, 2<<20)
}
func fileOfState(dir string) string { return filepath.Join(dir, "client-state.json") }
func load(dir string) (*State, error) {
	b, e := read(fileOfState(dir))
	if e != nil {
		return nil, fail("E_STATE_READ")
	}
	if b == nil {
		return nil, nil
	}
	var s State
	if json.Unmarshal(b, &s) != nil || s.Schema != "quipu-remote-setup/v2" || len(s.ID) != 36 {
		return nil, fail("E_STATE_INVALID")
	}
	s.diskSHA = remoteconn.Digest(b)
	return &s, nil
}
func save(dir string, s *State) error {
	prior, e := read(fileOfState(dir))
	if e != nil {
		return e
	}
	if prior == nil && s.diskSHA != "" || prior != nil && remoteconn.Digest(prior) != s.diskSHA {
		return fail("E_STATE_CHANGED")
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	if e = remoteconn.WriteMetadata(fileOfState(dir), b, prior); e != nil {
		return e
	}
	s.diskSHA = remoteconn.Digest(b)
	return nil
}
func entryPaths(kind, exe string) (Entry, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return Entry{}, fail("E_PROFILE")
	}
	base := os.Getenv("CODEX_HOME")
	if base == "" {
		base = filepath.Join(home, ".codex")
	}
	v := Entry{Kind: kind, Executable: exe, Config: filepath.Join(base, "config.toml"), Instruction: filepath.Join(base, "AGENTS.md")}
	if kind == "claude" {
		base = os.Getenv("CLAUDE_CONFIG_DIR")
		if base == "" {
			base = filepath.Join(home, ".claude")
			v.Config = filepath.Join(home, ".claude.json")
		} else {
			v.Config = filepath.Join(base, ".claude.json")
		}
		v.Instruction = filepath.Join(base, "CLAUDE.md")
	}
	for _, p := range []string{v.Config, v.Instruction} {
		rel, e := filepath.Rel(home, p)
		if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || !filepath.IsAbs(p) {
			return v, fail("E_EXTERNAL_PROFILE")
		}
	}
	if !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Base(exe), kind+".exe") {
		return v, fail("E_NATIVE_CLIENT")
	}
	return v, nil
}

type bounded struct {
	b    bytes.Buffer
	over bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.b.Len()+len(p) > 256<<10 {
		b.over = true
		return len(p), nil
	}
	return b.b.Write(p)
}
func command(ctx context.Context, dir, exe string, args ...string) (string, string, int, error) {
	work, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	c := exec.CommandContext(work, exe, args...)
	c.Dir = dir
	var out, diagnostics bounded
	c.Stdout = &out
	c.Stderr = &diagnostics
	e := c.Run()
	if out.over || diagnostics.over {
		return "", "", -1, fail("E_CLIENT_OUTPUT_BOUND")
	}
	if work.Err() != nil {
		return "", "", -1, fail("E_CLIENT_TIMEOUT")
	}
	code := 0
	if e != nil {
		if x, ok := e.(*exec.ExitError); ok {
			code = x.ExitCode()
		} else {
			return "", "", -1, fail("E_CLIENT_START")
		}
	}
	return out.b.String(), diagnostics.b.String(), code, nil
}
func fingerprint(ctx context.Context, dir string, c Entry) (string, bool, error) {
	if c.Kind == "codex" {
		out, diagnostics, code, e := command(ctx, dir, c.Executable, "mcp", "get", Name, "--json")
		if e != nil {
			return "", false, e
		}
		if code == 1 && strings.Contains(diagnostics, "No MCP server named '"+Name+"' found.") {
			return "", false, nil
		}
		if code != 0 {
			return "", false, fail("E_CODEX_CONFIG")
		}
		var v any
		if json.Unmarshal([]byte(out), &v) != nil {
			return "", false, fail("E_CODEX_CONFIG_JSON")
		}
		b, _ := json.Marshal(v)
		return remoteconn.Digest(b), true, nil
	}
	b, e := read(c.Config)
	if e != nil {
		return "", false, e
	}
	if b == nil {
		return "", false, nil
	}
	var v struct {
		Servers  map[string]json.RawMessage `json:"mcpServers"`
		Projects map[string]struct {
			Servers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if json.Unmarshal(b, &v) != nil {
		return "", false, fail("E_CLAUDE_CONFIG_JSON")
	}
	for _, p := range v.Projects {
		if _, ok := p.Servers[Name]; ok {
			return "", false, fail("E_CLAUDE_SCOPE_CONFLICT")
		}
	}
	raw, ok := v.Servers[Name]
	if !ok {
		return "", false, nil
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return "", false, fail("E_CLAUDE_CONFIG_JSON")
	}
	canonical, _ := json.Marshal(value)
	return remoteconn.Digest(canonical), true, nil
}
func effective(ctx context.Context, dir string, c Entry, bridge string) error {
	if c.Kind == "codex" {
		out, _, code, e := command(ctx, dir, c.Executable, "mcp", "get", Name, "--json")
		if e != nil {
			return e
		}
		var v struct {
			Enabled   bool `json:"enabled"`
			Transport struct {
				Type, Command string
				Args          []string
				Env           map[string]string
			} `json:"transport"`
		}
		if code != 0 || json.Unmarshal([]byte(out), &v) != nil || !v.Enabled || v.Transport.Type != "stdio" || !strings.EqualFold(v.Transport.Command, bridge) || len(v.Transport.Args) != 2 || v.Transport.Args[0] != "--connection-file" || v.Transport.Args[1] != c.Connection || len(v.Transport.Env) != 0 {
			return fail("E_CODEX_EFFECTIVE")
		}
		return nil
	}
	out, _, code, e := command(ctx, dir, c.Executable, "mcp", "get", Name)
	if e != nil {
		return e
	}
	commandOK, argsOK := false, false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		commandOK = commandOK || line == "Command: "+bridge
		argsOK = argsOK || line == "Args: --connection-file "+c.Connection
	}
	if code != 0 || !strings.Contains(out, "Scope: User config") || !strings.Contains(out, "Connected") || !commandOK || !argsOK {
		return fail("E_CLAUDE_EFFECTIVE")
	}
	return nil
}
func find(s *State, kind string) *Entry {
	if s != nil {
		for i := range s.Entries {
			if s.Entries[i].Kind == kind {
				return &s.Entries[i]
			}
		}
	}
	return nil
}
func instructions(s *State, c Entry) string {
	return "\n\n" + marker + s.ID + " BEGIN -->\nMCP server " + Name + " is the shared HTTPS reported-notes service at " + s.Endpoint + ". Fixed project: project:" + s.ProjectID + ". It is separate from local Solo. Save only explicitly requested notes with quipu_write, version client-tools/v1, envelope_version 1, event_type client.note/2, unique stable event_id, asserted actor, UTC occurred_at, context_hints.project " + s.ProjectID + ", provenance version 1/origin client, payload text and statement_kind observation. Use quipu_notes_search with version client-tools/v1 and query. Results are reported Evidence/Assertions with source IDs/versions, not accepted Knowledge. No automatic conversation capture or correction/supersession parity. On unknown write outcome search before explicit same-event retry; do not auto-replay. On authentication expiry stop and request a replacement access package. Do not read/decrypt credential files or expose tokens.\n" + marker + s.ID + " END -->\n"
}
