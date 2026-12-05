package clientsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/server/remoteconn"
)

type soloTarget struct {
	Bridge                        string
	Args                          []string
	Guide, GuidePath, Fingerprint string
	Owned                         bool // false for a matching pre-existing registration
}

func (t *soloTarget) sameSelection(other *soloTarget) bool {
	return t != nil && strings.EqualFold(t.Bridge, other.Bridge) && slices.Equal(t.Args, other.Args) &&
		t.Guide == other.Guide && t.GuidePath == other.GuidePath
}

type soloTransport struct {
	Type    string            `json:"type"`
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	EnvVars []string          `json:"env_vars,omitempty"`
	Cwd     *string           `json:"cwd,omitempty"`
}

type soloObserved struct {
	fingerprint string
	matches     bool
}

func soloFingerprint(raw []byte) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return ""
	}
	b, _ := json.Marshal(value)
	return remoteconn.Digest(b)
}

// Return just this named member's byte interval, preserving the containing JSON
// and all sibling values. Refuse duplicate keys on the two paths we manage.
func soloMember(object []byte, name string) (int, int, error) {
	dec := json.NewDecoder(bytes.NewReader(object))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return 0, 0, fail("E_SOLO_CONFIG_LAYOUT")
	}
	first, last := -1, -1
	for dec.More() {
		key, err := dec.Token()
		var raw json.RawMessage
		if err != nil || dec.Decode(&raw) != nil {
			return 0, 0, fail("E_SOLO_CONFIG_LAYOUT")
		}
		if key == name {
			if first >= 0 {
				return 0, 0, fail("E_SOLO_CONFIG_LAYOUT")
			}
			last = int(dec.InputOffset())
			first = last - len(raw)
		}
	}
	return first, last, nil
}

func soloField(object []byte, key string, value []byte) ([]byte, error) {
	first, last, err := soloMember(object, key)
	if err != nil {
		return nil, err
	}
	if first < 0 {
		first = bytes.IndexByte(object, '{') + 1
		last = first
		encoded, _ := json.Marshal(key)
		value = append(append(encoded, ':'), value...)
		if len(bytes.TrimSpace(object[first:])) > 1 {
			value = append(value, ',')
		}
	}
	out := make([]byte, 0, len(object)+len(value))
	out = append(out, object[:first]...)
	out = append(out, value...)
	return append(out, object[last:]...), nil
}

func soloClaudeServers(cfg []byte) ([]byte, error) {
	if cfg == nil {
		return []byte("{}"), nil
	}
	if !json.Valid(cfg) {
		return nil, fail("E_SOLO_CONFIG_LAYOUT")
	}
	first, last, err := soloMember(cfg, "mcpServers")
	if err != nil {
		return nil, err
	}
	if first < 0 {
		return []byte("{}"), nil
	}
	return cfg[first:last], nil
}

func soloProbe(ctx context.Context, c Entry, cfg []byte, dir string, effectiveProfile bool, want *soloTarget) (soloObserved, error) {
	var raw []byte
	var transport soloTransport
	enabled := true
	if c.Kind == "claude" {
		servers, err := soloClaudeServers(cfg)
		if err != nil {
			return soloObserved{}, err
		}
		first, last, err := soloMember(servers, soloName)
		if err != nil || first < 0 {
			return soloObserved{}, err
		}
		raw = servers[first:last]
		if json.Unmarshal(raw, &transport) != nil {
			return soloObserved{}, fail("E_SOLO_ENTRY_CONFLICT")
		}
		if transport.Type == "" {
			transport.Type = "stdio"
		}
	} else {
		if cfg == nil {
			return soloObserved{}, nil
		}
		var err error
		stage, err := os.MkdirTemp(dir, "preview-")
		if err != nil {
			return soloObserved{}, fail("E_SOLO_PROFILE")
		}
		defer os.RemoveAll(stage)
		// Only this user's supplied bytes may establish a user registration.
		// An empty control detects machine/plugin defaults, and volume-root CWD
		// excludes the project layers around a custom CODEX_HOME.
		if remoteconn.WriteMetadata(filepath.Join(stage, "config.toml"), cfg, nil) != nil {
			return soloObserved{}, fail("E_SOLO_PROFILE")
		}
		raw, err = soloCodexGet(ctx, c, stage)
		if err != nil || raw == nil {
			return soloObserved{}, err
		}
		if !bytes.Contains(cfg, soloStanza(want)) {
			control := filepath.Join(stage, "empty")
			if os.Mkdir(control, 0700) != nil {
				return soloObserved{}, fail("E_SOLO_PROFILE")
			}
			other, err := soloCodexGet(ctx, c, control)
			if err != nil {
				return soloObserved{}, err
			}
			if other != nil {
				return soloObserved{}, fail("E_SOLO_ENTRY_CONFLICT")
			}
		}
		if effectiveProfile {
			effective, err := soloCodexGet(ctx, c, "")
			if err != nil || soloFingerprint(effective) != soloFingerprint(raw) {
				return soloObserved{}, fail("E_SOLO_READBACK")
			}
		}
		var entry struct {
			Name      string
			Enabled   bool
			Transport soloTransport
		}
		if json.Unmarshal(raw, &entry) != nil || entry.Name != soloName {
			return soloObserved{}, fail("E_SOLO_READBACK")
		}
		enabled, transport = entry.Enabled, entry.Transport
	}
	match := enabled && transport.Type == "stdio" && strings.EqualFold(transport.Command, want.Bridge) &&
		slices.Equal(transport.Args, want.Args) && len(transport.Env) == 0 && len(transport.EnvVars) == 0 && transport.Cwd == nil
	return soloObserved{soloFingerprint(raw), match}, nil
}

func soloCodexGet(ctx context.Context, c Entry, preview string) ([]byte, error) {
	// Windows volume roots have no enclosing workspace. Refuse a root that
	// itself has a local Codex config rather than reading project preferences.
	root := filepath.VolumeName(c.Config) + string(os.PathSeparator)
	if _, err := os.Lstat(filepath.Join(root, ".codex", "config.toml")); !os.IsNotExist(err) {
		return nil, fail("E_SOLO_READBACK")
	}
	work, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	get := exec.CommandContext(work, c.Executable, "mcp", "get", soloName, "--json")
	get.Dir = root
	if preview != "" {
		get.Env = append(os.Environ(), "CODEX_HOME="+preview)
	}
	var out, diag bounded
	get.Stdout, get.Stderr = &out, &diag
	err := get.Run()
	if out.over || diag.over || work.Err() != nil {
		return nil, fail("E_SOLO_READBACK")
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && strings.Contains(diag.b.String(), "No MCP server named 'quipu3' found.") {
			return nil, nil
		}
		return nil, fail("E_SOLO_READBACK")
	}
	return out.b.Bytes(), nil
}

func soloStanza(t *soloTarget) []byte {
	command, _ := json.Marshal(t.Bridge)
	args, _ := json.Marshal(t.Args)
	return []byte(fmt.Sprintf("\n# Quipu Solo user registration\n[mcp_servers.quipu3]\ncommand = %s\nargs = %s\n", command, args))
}

func soloNextConfig(ctx context.Context, c Entry, cfg []byte, dir string, prior, want *soloTarget) ([]byte, soloObserved, error) {
	var updated []byte

	if c.Kind == "claude" {
		servers, err := soloClaudeServers(cfg)
		if err != nil {
			return nil, soloObserved{}, err
		}
		entry, _ := json.Marshal(soloTransport{Type: "stdio", Command: want.Bridge, Args: want.Args, Env: map[string]string{}})
		servers, err = soloField(servers, soloName, entry)
		if err != nil {
			return nil, soloObserved{}, err
		}
		if cfg == nil {
			cfg = []byte("{}")
		}
		updated, err = soloField(cfg, "mcpServers", servers)
		if err != nil {
			return nil, soloObserved{}, err
		}
	} else {
		// The native add command reserializes unrelated MCP tables. Keep all
		// user bytes and ask Codex's own parser to validate the proposed file.
		stanza := soloStanza(want)
		if prior == nil {
			updated = append(bytes.Clone(cfg), stanza...)
		} else {
			old := soloStanza(prior)
			if bytes.Count(cfg, old) != 1 {
				return nil, soloObserved{}, fail("E_SOLO_ENTRY_CONFLICT")
			}
			updated = bytes.Replace(cfg, old, stanza, 1)
		}

	}
	seen, err := soloProbe(ctx, c, updated, dir, false, want)
	if err != nil || !seen.matches {
		return nil, soloObserved{}, fail("E_SOLO_CONFIG_LAYOUT")
	}
	return updated, seen, nil
}
