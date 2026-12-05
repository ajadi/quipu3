package clientsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

// Test-only in-process interruption seam. No CLI flag or environment variable
// can select a failure. Every external effect has a previously saved intent.
var afterEffect func(string) error

func checkpoint(name string) error {
	if afterEffect != nil {
		return afterEffect(name)
	}
	return nil
}

func profileState(dir string) error {
	home, err := os.UserHomeDir()
	rel, e := filepath.Rel(home, dir)
	if err != nil || !filepath.IsAbs(dir) || e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fail("E_EXTERNAL_STATE")
	}
	return nil
}

func validateState(dir, bridge string, s *State) error {
	if domain.ValidateID(s.ID) != nil || s.Bridge != bridge || !filepath.IsAbs(bridge) || len(s.Entries) > 2 {
		return fail("E_APP_BINDING")
	}
	seen := map[string]bool{}
	for _, c := range s.Entries {
		if c.Kind != "codex" && c.Kind != "claude" || seen[c.Kind] {
			return fail("E_STATE_INVALID")
		}
		seen[c.Kind] = true
		current, err := entryPaths(c.Kind, c.Executable)
		if err != nil || current.Config != c.Config || current.Instruction != c.Instruction || c.Bridge != bridge || c.Connection != filepath.Join(dir, s.ID+"-"+c.Kind+".connection.json") || domain.ValidateID(c.GrantID) != nil || len(c.ConnectionSHA) != 64 || c.Block != instructions(s, c) {
			return fail("E_PROFILE_OR_STATE_CHANGED")
		}
		switch c.Phase {
		case "prepared", "imported", "register_pending":
			if c.Created {
				return fail("E_STATE_INVALID")
			}
		case "registered", "guide_pending", "complete":
			if !c.Created || len(c.EntrySHA) != 64 {
				return fail("E_STATE_INVALID")
			}
		default:
			return fail("E_STATE_INVALID")
		}
		switch c.Removal {
		case "":
		case "registration_pending", "registration_removed", "guide_pending", "guide_removed", "credential_pending", "done":
			if !s.Removing {
				return fail("E_STATE_INVALID")
			}
		default:
			return fail("E_STATE_INVALID")
		}
	}
	return nil
}

// Match the exact intended execution fields before adopting a registration
// after a crash between the CLI side effect and the next journal commit.
func intended(ctx context.Context, dir string, c Entry) error {
	var raw []byte
	if c.Kind == "codex" {
		out, _, code, err := command(ctx, dir, c.Executable, "mcp", "get", Name, "--json")
		if err != nil || code != 0 {
			return fail("E_REGISTRATION_NOT_VISIBLE")
		}
		raw = []byte(out)
		var v struct {
			Enabled   bool
			Transport struct {
				Type, Command string
				Args          []string
				EnvVars       []string `json:"env_vars"`
				Env           map[string]string
				Cwd           *string
			}
		}
		if json.Unmarshal(raw, &v) != nil || !v.Enabled || v.Transport.Type != "stdio" || v.Transport.Command != c.Bridge || len(v.Transport.Args) != 2 || v.Transport.Args[0] != "--connection-file" || v.Transport.Args[1] != c.Connection || len(v.Transport.Env) != 0 || len(v.Transport.EnvVars) != 0 || v.Transport.Cwd != nil {
			return fail("E_CHANGED_ENTRY_PRESERVED")
		}
		return nil
	}
	b, err := read(c.Config)
	var config struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err != nil || json.Unmarshal(b, &config) != nil {
		return fail("E_CLAUDE_CONFIG_JSON")
	}
	raw = config.Servers[Name]
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return fail("E_CHANGED_ENTRY_PRESERVED")
	}
	for key := range value {
		if key != "type" && key != "command" && key != "args" && key != "env" {
			return fail("E_CHANGED_ENTRY_PRESERVED")
		}
	}
	var v struct {
		Type, Command string
		Args          []string
		Env           map[string]string
	}
	if json.Unmarshal(raw, &v) != nil || v.Type != "stdio" || v.Command != c.Bridge || len(v.Args) != 2 || v.Args[0] != "--connection-file" || v.Args[1] != c.Connection || len(v.Env) != 0 {
		return fail("E_CHANGED_ENTRY_PRESERVED")
	}
	return nil
}

func ownedRegistration(ctx context.Context, dir string, c *Entry) (bool, error) {
	sha, present, err := fingerprint(ctx, dir, *c)
	if err != nil {
		return false, err
	}
	if !present {
		return false, nil
	}
	if c.Created {
		if sha != c.EntrySHA {
			return true, fail("E_CHANGED_ENTRY_PRESERVED")
		}
		return true, nil
	}
	if c.Phase != "register_pending" {
		return true, fail("E_NAME_CONFLICT")
	}
	if err = intended(ctx, dir, *c); err != nil {
		return true, err
	}
	c.EntrySHA = sha
	c.Created = true
	c.Phase = "registered"
	return true, nil
}

func Apply(ctx context.Context, o Options) (Result, error) {
	r := Result{Status: "ERROR", Codex: "NOT_SELECTED", Claude: "NOT_SELECTED"}
	if runtime.GOOS != "windows" {
		return r, fail("E_CLIENT_PLATFORM_NOT_QUALIFIED")
	}
	endpoint, err := setup.Endpoint(o.Address, o.Port)
	if err != nil {
		return r, fail("E_HTTPS_ADDRESS")
	}
	if !filepath.IsAbs(o.BridgeExe) || filepath.Base(o.BridgeExe) != "quipu3-remote.exe" || profileState(o.StateDir) != nil {
		return r, fail("E_PATH")
	}
	if _, err = remoteconn.ReadPublic(o.BridgeExe, 128<<20); err != nil {
		return r, fail("E_BRIDGE_FILE")
	}
	if o.CodexAccess == "" && o.ClaudeAccess == "" {
		return r, fail("E_SELECT_CLIENT")
	}
	if store.EnsureLocalPrivateDir(o.StateDir) != nil {
		return r, fail("E_STATE_DIRECTORY")
	}
	unlock, err := lockSetup(o.StateDir)
	if err != nil {
		return r, err
	}
	defer unlock()
	s, err := load(o.StateDir)
	if err != nil {
		return r, err
	}
	if s == nil {
		id, e := api.NewID()
		if e != nil {
			return r, e
		}
		s = &State{Schema: "quipu-remote-setup/v2", ID: id, Endpoint: endpoint, Bridge: o.BridgeExe}
	}
	if s.Removing {
		return r, fail("E_REMOVAL_IN_PROGRESS")
	}
	if s.Endpoint != endpoint {
		return r, fail("E_EXISTING_ENDPOINT")
	}
	if err = validateState(o.StateDir, o.BridgeExe, s); err != nil {
		return r, err
	}
	type selection struct {
		c    Entry
		path string
		a    setup.Access
	}
	var selected []selection
	selectedKinds := map[string]bool{}
	for _, choice := range []struct{ kind, path, exe string }{{"codex", o.CodexAccess, o.CodexExe}, {"claude", o.ClaudeAccess, o.ClaudeExe}} {
		if choice.path == "" {
			continue
		}
		selectedKinds[choice.kind] = true
		c, e := entryPaths(choice.kind, choice.exe)
		if e != nil {
			return r, e
		}
		if _, e = remoteconn.SecureRead(choice.path, 8192); e != nil {
			return r, fail("E_PRIVATE_ACCESS_FILE")
		}
		a, e := setup.ReadAccess(choice.path)
		if e != nil || a.Endpoint != endpoint || a.ClientKind != choice.kind {
			return r, fail("E_ACCESS_TARGET")
		}
		if s.ProjectID == "" {
			s.ProjectID = a.ProjectID
		}
		if s.ProjectID != a.ProjectID {
			return r, fail("E_PROJECT_MISMATCH")
		}
		for _, prior := range selected {
			if prior.a.GrantID == a.GrantID {
				return r, fail("E_GRANT_REUSE")
			}
		}
		old := find(s, choice.kind)
		if old != nil {
			if old.Config != c.Config || old.Instruction != c.Instruction || old.Executable != c.Executable {
				return r, fail("E_PROFILE_CHANGED")
			}
			if old.GrantID != a.GrantID {
				return r, fail("E_ROTATION_REQUIRES_EXPLICIT_REMOVE")
			}
			copy := *old
			present, e := ownedRegistration(ctx, o.StateDir, &copy)
			if e != nil {
				return r, e
			}
			if old.Created && !present {
				return r, fail("E_OWNED_ENTRY_MISSING")
			}
		} else {
			_, present, e := fingerprint(ctx, o.StateDir, c)
			if e != nil {
				return r, e
			}
			if present {
				return r, fail("E_NAME_CONFLICT")
			}
		}
		if e = remoteconn.Preflight(ctx, a, o.CAFile); e != nil {
			return r, fail("E_SERVER_PREFLIGHT")
		}
		selected = append(selected, selection{c, choice.path, a})
	}
	for _, c := range s.Entries {
		if c.Phase != "complete" && !selectedKinds[c.Kind] {
			return r, fail("E_PENDING_SELECTION_REQUIRED")
		}
	}
	for _, chosen := range selected {
		c := find(s, chosen.c.Kind)
		wasComplete := c != nil && c.Phase == "complete"
		if c == nil {
			entry := chosen.c
			entry.Bridge = o.BridgeExe
			entry.GrantID = chosen.a.GrantID
			entry.Connection = filepath.Join(o.StateDir, s.ID+"-"+entry.Kind+".connection.json")
			entry.Block = instructions(s, entry)
			entry.Phase = "prepared"
			_, encrypted, e := remoteconn.PrepareImport(ctx, chosen.path, endpoint, entry.Kind, o.CAFile)
			if e != nil {
				return r, fail("E_PRIVATE_CONNECTION_PREPARE")
			}
			entry.ConnectionSHA = remoteconn.Digest(encrypted)
			s.Entries = append(s.Entries, entry)
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
			if e = checkpoint("apply.intent"); e != nil {
				return r, e
			}
			c = &s.Entries[len(s.Entries)-1]
			if e = remoteconn.PrivateWrite(c.Connection, encrypted); e != nil {
				return r, fail("E_PRIVATE_CONNECTION_IMPORT")
			}
			if e = checkpoint("apply.credential"); e != nil {
				return r, e
			}
			c.Phase = "imported"
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
		}
		if c.Phase == "prepared" {
			b, e := read(c.Connection)
			if e != nil {
				return r, e
			}
			if b == nil {
				_, encrypted, e := remoteconn.PrepareImport(ctx, chosen.path, endpoint, c.Kind, o.CAFile)
				if e != nil {
					return r, fail("E_PRIVATE_CONNECTION_PREPARE")
				}
				c.ConnectionSHA = remoteconn.Digest(encrypted)
				if e = save(o.StateDir, s); e != nil {
					return r, e
				}
				if e = remoteconn.PrivateWrite(c.Connection, encrypted); e != nil {
					return r, e
				}
				if e = checkpoint("apply.credential"); e != nil {
					return r, e
				}
			} else if remoteconn.Digest(b) != c.ConnectionSHA {
				return r, fail("E_CONNECTION_CHANGED")
			}
			c.Phase = "imported"
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
		}
		b, e := remoteconn.SecureRead(c.Connection, 16384)
		if e != nil || remoteconn.Digest(b) != c.ConnectionSHA {
			return r, fail("E_CONNECTION_CHANGED")
		}
		if _, _, e = remoteconn.Load(c.Connection); e != nil {
			return r, fail("E_CONNECTION_INVALID")
		}
		if c.Phase == "imported" {
			c.Phase = "register_pending"
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
		}
		if c.Phase == "register_pending" {
			present, e := ownedRegistration(ctx, o.StateDir, c)
			if e != nil {
				return r, e
			}
			if !present {
				args := []string{"mcp", "add", Name, "--", c.Bridge, "--connection-file", c.Connection}
				if c.Kind == "claude" {
					args = []string{"mcp", "add", "--transport", "stdio", "--scope", "user", Name, "--", c.Bridge, "--connection-file", c.Connection}
				}
				_, _, code, e := command(ctx, o.StateDir, c.Executable, args...)
				if e != nil || code != 0 {
					return r, fail("E_CLIENT_REGISTRATION")
				}
				if e = checkpoint("apply.registration"); e != nil {
					return r, e
				}
				if _, e = ownedRegistration(ctx, o.StateDir, c); e != nil {
					return r, e
				}
				if !c.Created {
					return r, fail("E_REGISTRATION_NOT_VISIBLE")
				}
			}
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
		}
		if c.Created {
			present, e := ownedRegistration(ctx, o.StateDir, c)
			if e != nil {
				return r, e
			}
			if !present {
				return r, fail("E_OWNED_ENTRY_MISSING")
			}
		}
		// The owned registration is durable BEFORE health or instruction work.
		if e = effective(ctx, o.StateDir, *c, c.Bridge); e != nil {
			return r, e
		}
		guide, e := read(c.Instruction)
		if e != nil || !utf8.Valid(guide) {
			return r, fail("E_INSTRUCTIONS_CONFLICT")
		}
		if c.Phase == "registered" {
			if bytes.Contains(guide, []byte(marker)) {
				return r, fail("E_INSTRUCTIONS_CONFLICT")
			}
			c.GuideBeforeSHA = remoteconn.Digest(guide)
			c.Phase = "guide_pending"
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
		}
		if c.Phase == "guide_pending" {
			if bytes.Count(guide, []byte(c.Block)) == 0 {
				if bytes.Contains(guide, []byte(marker)) || remoteconn.Digest(guide) != c.GuideBeforeSHA {
					return r, fail("E_INSTRUCTIONS_CHANGED")
				}
				if e = remoteconn.WriteMetadata(c.Instruction, append(append([]byte(nil), guide...), []byte(c.Block)...), guide); e != nil {
					return r, fail("E_INSTRUCTIONS_WRITE")
				}
				if e = checkpoint("apply.instructions"); e != nil {
					return r, e
				}
			} else if bytes.Count(guide, []byte(c.Block)) != 1 {
				return r, fail("E_INSTRUCTIONS_CHANGED")
			}
			c.Phase = "complete"
			if e = save(o.StateDir, s); e != nil {
				return r, e
			}
			if e = checkpoint("apply.complete"); e != nil {
				return r, e
			}
		} else if bytes.Count(guide, []byte(c.Block)) != 1 {
			return r, fail("E_INSTRUCTIONS_CHANGED")
		}
		if c.Kind == "codex" {
			r.Codex = "REGISTERED_RESTART_CLIENT"
			if wasComplete {
				r.Codex = "ALREADY_REGISTERED"
			}
		} else {
			r.Claude = "CONNECTED_RESTART_CLIENT"
			if wasComplete {
				r.Claude = "ALREADY_CONNECTED"
			}
		}
	}
	r.Status = "CONFIGURED_REPORTED_NOTES_ONLY"
	return r, nil
}

func Remove(ctx context.Context, dir, bridge string) (Result, error) {
	r := Result{Status: "REMOVED_DATA_UNTOUCHED", Codex: "NOT_OWNED", Claude: "NOT_OWNED"}
	if profileState(dir) != nil {
		return r, fail("E_EXTERNAL_STATE")
	}
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return r, nil
	}
	if store.EnsureLocalPrivateDir(dir) != nil {
		return r, fail("E_STATE_DIRECTORY")
	}
	unlock, err := lockSetup(dir)
	if err != nil {
		return r, err
	}
	defer unlock()
	s, err := load(dir)
	if err != nil {
		return r, err
	}
	if s == nil {
		return r, nil
	}
	if err = validateState(dir, bridge, s); err != nil {
		return r, err
	}
	// Validate all outstanding entries before any client is changed. Completed
	// removals are skipped, even if a later unrelated same-name entry appears.
	for i := range s.Entries {
		c := &s.Entries[i]
		if c.Removal == "done" {
			continue
		}
		if c.Removal == "" || c.Removal == "registration_pending" {
			if _, e := ownedRegistration(ctx, dir, c); e != nil {
				return r, e
			}
		}
		guide, e := read(c.Instruction)
		if e != nil {
			return r, e
		}
		count := bytes.Count(guide, []byte(c.Block))
		if count > 1 || count == 0 && bytes.Contains(guide, []byte(marker+s.ID)) || !s.Removing && c.Phase == "complete" && count != 1 {
			return r, fail("E_CHANGED_INSTRUCTIONS_PRESERVED")
		}
		b, e := read(c.Connection)
		if e != nil {
			return r, e
		}
		if b != nil && remoteconn.Digest(b) != c.ConnectionSHA {
			return r, fail("E_CONNECTION_CHANGED")
		}
	}
	wasRemoving := s.Removing
	s.Removing = true
	if err = save(dir, s); err != nil {
		return r, err
	}
	if !wasRemoving {
		if err = checkpoint("remove.intent"); err != nil {
			return r, err
		}
	}
	for i := range s.Entries {
		c := &s.Entries[i]
		if c.Removal == "done" {
			continue
		}
		if c.Removal == "" {
			c.Removal = "registration_pending"
			if err = save(dir, s); err != nil {
				return r, err
			}
		}
		if c.Removal == "registration_pending" {
			present, e := ownedRegistration(ctx, dir, c)
			if e != nil {
				return r, e
			}
			if present {
				args := []string{"mcp", "remove", Name}
				if c.Kind == "claude" {
					args = append(args, "--scope", "user")
				}
				_, _, code, e := command(ctx, dir, c.Executable, args...)
				if e != nil || code != 0 {
					return r, fail("E_REMOVE_FAILED")
				}
				if e = checkpoint("remove.registration"); e != nil {
					return r, e
				}
			}
			c.Removal = "registration_removed"
			if err = save(dir, s); err != nil {
				return r, err
			}
		}
		if c.Removal == "registration_removed" {
			c.Removal = "guide_pending"
			if err = save(dir, s); err != nil {
				return r, err
			}
		}
		if c.Removal == "guide_pending" {
			guide, e := read(c.Instruction)
			if e != nil {
				return r, e
			}
			count := bytes.Count(guide, []byte(c.Block))
			if count == 1 {
				if e = remoteconn.WriteMetadata(c.Instruction, bytes.Replace(guide, []byte(c.Block), nil, 1), guide); e != nil {
					return r, e
				}
				if e = checkpoint("remove.instructions"); e != nil {
					return r, e
				}
			} else if count != 0 || bytes.Contains(guide, []byte(marker+s.ID)) {
				return r, fail("E_CHANGED_INSTRUCTIONS_PRESERVED")
			}
			c.Removal = "guide_removed"
			if err = save(dir, s); err != nil {
				return r, err
			}
		}
		if c.Removal == "guide_removed" {
			c.Removal = "credential_pending"
			if err = save(dir, s); err != nil {
				return r, err
			}
		}
		if c.Removal == "credential_pending" {
			b, e := read(c.Connection)
			if e != nil {
				return r, e
			}
			if b != nil {
				if remoteconn.Digest(b) != c.ConnectionSHA {
					return r, fail("E_CONNECTION_CHANGED")
				}
				if os.Remove(c.Connection) != nil {
					return r, fail("E_CREDENTIAL_REMOVE")
				}
				if e = checkpoint("remove.credential"); e != nil {
					return r, e
				}
			}
			c.Removal = "done"
			if err = save(dir, s); err != nil {
				return r, err
			}
			if err = checkpoint("remove.entry"); err != nil {
				return r, err
			}
		}
		if c.Kind == "codex" {
			r.Codex = "REMOVED"
		} else {
			r.Claude = "REMOVED"
		}
	}
	if os.Remove(fileOfState(dir)) != nil {
		return r, fail("E_STATE_REMOVE")
	}
	if err = checkpoint("remove.state"); err != nil {
		return r, err
	}
	return r, nil
}
