//go:build windows

package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
	"github.com/ajadi/quipu3/server/setup"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// This test exercises the supplied executable in a fresh private profile.
// Go's own test runner is only the MCP and HTTPS client. No provider or SCM runs.
func TestColleagueModesActualExecutable(t *testing.T) {
	binary := os.Getenv("QUIPU_COLLEAGUE_BINARY")
	if binary == "" {
		t.Skip("requires the candidate Windows executable")
	}
	base := os.Getenv("QUIPU_SOLO_TEST_ROOT")
	if !filepath.IsAbs(binary) || !filepath.IsAbs(base) {
		t.Fatal("absolute binary and private synthetic fixture parent required")
	}
	root, err := os.MkdirTemp(base, "qc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	for name, relative := range map[string]string{"HOME": "home", "USERPROFILE": "home", "APPDATA": "home/roaming", "LOCALAPPDATA": "home/local", "CODEX_HOME": "codex", "CLAUDE_CONFIG_DIR": "claude", "TEMP": "tmp", "TMP": "tmp"} {
		path := filepath.Join(root, relative)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, path)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	data := filepath.Join(root, "data")
	run := func(args ...string) []byte {
		t.Helper()
		call, done := context.WithTimeout(ctx, 25*time.Second)
		defer done()
		cmd := exec.CommandContext(call, binary, args...)
		cmd.Dir = root
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		err := cmd.Run()
		for _, prefix := range []string{"qcg1.", "qdg1."} {
			if bytes.Contains(out.Bytes(), []byte(prefix)) || bytes.Contains(diag.Bytes(), []byte(prefix)) {
				t.Fatal("a command disclosed a grant token")
			}
		}
		if err != nil {
			t.Fatalf("%s %s failed: %v, %s", args[0], args[1], err, diag.Bytes())
		}
		return out.Bytes()
	}
	type settings struct {
		Mode, Data, Core, Project, Database, Config, Endpoint string
		ProjectID                                             string `json:"project_id"`
	}
	read := func(args ...string) settings {
		t.Helper()
		var s settings
		if err := json.Unmarshal(run(args...), &s); err != nil {
			t.Fatalf("settings result: %v", err)
		}
		for _, path := range []string{s.Project, s.Database} {
			rel, err := filepath.Rel(data, path)
			if err != nil || !filepath.IsLocal(rel) {
				t.Fatal("settings points outside the synthetic data directory")
			}
		}
		if domain.ValidateID(s.Core) != nil || domain.ValidateID(s.ProjectID) != nil {
			t.Fatal("missing saved binding")
		}
		return s
	}
	local := read("settings", "apply", "--data-dir", data, "--mode", "local", "--autostart=false")
	check := func(s settings, mode string) {
		t.Helper()
		if s.Core != local.Core || s.ProjectID != local.ProjectID || s.Mode != mode || s.Database != local.Database || s.Project != local.Project {
			t.Fatalf("mode %s lost the local binding", mode)
		}
	}
	check(read("settings", "show", "--data-dir", data), "local")
	var init struct {
		Core string `json:"core_id"`
	}
	if err := json.Unmarshal(run("init", "--project", local.Project, "--db", local.Database), &init); err != nil || init.Core != local.Core {
		t.Fatal("portable init changed the existing Core")
	}
	scope := "project:" + local.ProjectID
	instructions := run("solo-instructions", "--project", local.Project)
	if !bytes.Contains(instructions, []byte(scope)) || !bytes.Contains(instructions, []byte("quipu_write")) {
		t.Fatal("instructions do not address this project")
	}
	mcpClient := func() *protocol.Client {
		return protocol.NewClient(&protocol.Implementation{Name: "synthetic-colleague", Version: "1"}, nil)
	}
	stdio := func(args ...string) *protocol.ClientSession {
		t.Helper()
		process := exec.CommandContext(ctx, binary, args...)
		process.Dir = root
		s, err := mcpClient().Connect(ctx, &protocol.CommandTransport{Command: process}, nil)
		if err != nil {
			t.Fatal("stdio MCP connection failed", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	call := func(s *protocol.ClientSession, name string, args map[string]any) []byte {
		t.Helper()
		reply, err := s.CallTool(ctx, &protocol.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s failed: %v", name, err)
		}
		if reply.IsError {
			t.Fatalf("%s returned a tool error", name)
		}
		if reply.StructuredContent != nil {
			b, err := json.Marshal(reply.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		if len(reply.Content) == 1 {
			if txt, ok := reply.Content[0].(*protocol.TextContent); ok && json.Valid([]byte(txt.Text)) {
				return []byte(txt.Text)
			}
		}
		t.Fatalf("invalid %s result", name)
		return nil
	}
	selector := map[string]string{"current_project": scope, "consumer": "client"}
	const atom = "Colleague synthetic saffron lighthouse"
	const note = "Colleague synthetic violet compass"
	localSearch := func(s *protocol.ClientSession, text string) []byte {
		return call(s, "quipu_search", map[string]any{"version": memmcp.ExplicitToolsVersion, "selector": selector, "query": text, "limit": 8, "plan": map[string]any{"schema": domain.SearchPlanVersion, "budgets": domain.SearchBudgets{}}})
	}
	localArgs := []string{"solo-serve", "--project", local.Project, "--db", local.Database}
	s := stdio(localArgs...)
	raw := call(s, "quipu_write", map[string]any{"version": memmcp.ExplicitToolsVersion, "request": map[string]any{"selector": selector, "write": map[string]any{"content": atom, "scope": map[string]string{"mode": ""}, "provenance": map[string]string{"author": "assistant", "source_act": "assertion"}}, "memberships": []string{scope}, "reason": "test mode continuity"}})
	var saved struct {
		Receipt struct {
			ID string `json:"object_id"`
		} `json:"receipt"`
	}
	if json.Unmarshal(raw, &saved) != nil || domain.ValidateID(saved.Receipt.ID) != nil || !bytes.Contains(localSearch(s, atom), []byte(saved.Receipt.ID)) {
		t.Fatal("local write/search did not round-trip")
	}
	check(read("settings", "check", "--data-dir", data), "local")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(local.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("portable init, instructions and local MCP write/search passed")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	sharedArgs := []string{"settings", "apply", "--data-dir", data, "--mode", "shared", "--listen", "127.0.0.1", "--peer", "127.0.0.1", "--port", strconv.Itoa(port), "--autostart=false"}
	live := true
	defer func() {
		if live {
			stop, done := context.WithTimeout(context.Background(), 15*time.Second)
			defer done()
			if err := exec.CommandContext(stop, binary, "host", "stop", "--data", data).Run(); err != nil {
				t.Error("fixture host cleanup failed", err)
			}
		}
	}()
	shared := read(sharedArgs...)
	check(shared, "shared")
	// Only this fixture's loopback socket and foreground owner are admitted.
	uri, err := url.Parse(shared.Endpoint)
	if err != nil || uri.Scheme != "https" || uri.Hostname() != "127.0.0.1" || uri.Port() != strconv.Itoa(port) || uri.Path != "/mcp" {
		t.Fatal("unexpected shared endpoint")
	}
	run("host", "start", "--data", data)
	type dev struct {
		Access setup.Access `json:"access"`
		PEM    string       `json:"ca_pem"`
		Source string       `json:"-"`
	}
	enroll := func(name, kind string) dev {
		t.Helper()
		var issued struct {
			Grant string `json:"grant_id"`
			File  string `json:"access_file"`
		}
		if json.Unmarshal(run("device", "enroll", "--config", shared.Config, "--client-id", name, "--client-kind", kind), &issued) != nil || domain.ValidateID(issued.Grant) != nil {
			t.Fatal("no device receipt")
		}
		rel, err := filepath.Rel(root, issued.File)
		if err != nil || !filepath.IsLocal(rel) {
			t.Fatal("device handoff outside this fixture")
		}
		b, err := os.ReadFile(issued.File)
		var d dev
		if err != nil || json.Unmarshal(b, &d) != nil || d.Access.GrantID != issued.Grant || d.Access.ClientID != name || d.Access.ClientKind != kind || d.Access.ProjectID != local.ProjectID || d.Access.Endpoint != shared.Endpoint || d.Access.Token == "" {
			t.Fatal("device package binding invalid")
		}
		d.Source = issued.File
		return d
	}
	a, b := enroll("test-laptop", "codex"), enroll("test-desk", "claude")
	if a.Access.GrantID == b.Access.GrantID || a.PEM == "" || a.PEM != b.PEM {
		t.Fatal("independent devices or host TLS binding missing")
	}
	expectDevices := func(devices ...dev) {
		t.Helper()
		var list struct {
			Devices []struct {
				Grant  string `json:"grant_id"`
				Client string `json:"client_id"`
			}
		}
		if json.Unmarshal(run("device", "list", "--data-dir", data), &list) != nil || len(list.Devices) != len(devices) {
			t.Fatal("incorrect active-device list")
		}
		for _, wanted := range devices {
			found := false
			for _, got := range list.Devices {
				if got.Grant == wanted.Access.GrantID && got.Client == wanted.Access.ClientID {
					found = true
				}
			}
			if !found {
				t.Fatal("active device missing from owner list")
			}
		}
	}
	expectDevices(a, b)
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM([]byte(a.PEM)) {
		t.Fatal("invalid handoff CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := func(d dev) *http.Client {
		return &http.Client{Transport: bearerTransport{transport, d.Access.Token}, Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	status := func(d dev, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+uri.Host+"/v1/capabilities", strings.NewReader(`{"version":"remote-client/v1"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client(d).Do(req)
		if err != nil {
			t.Fatal("HTTPS request failed", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<17))
		if err != nil || resp.StatusCode != want || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatalf("API response status=%d want=%d", resp.StatusCode, want)
		}
		if want == http.StatusOK && !bytes.Contains(body, []byte(scope)) {
			t.Fatal("API capabilities point to a different project")
		}
	}
	connect := func(d dev) *protocol.ClientSession {
		t.Helper()
		c, err := mcpClient().Connect(ctx, &protocol.StreamableClientTransport{Endpoint: shared.Endpoint, HTTPClient: client(d), DisableStandaloneSSE: true, MaxRetries: -1}, nil)
		if err != nil {
			t.Fatal("grant-bound TLS MCP connection failed")
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	status(a, 200)
	status(b, 200)
	first, second := connect(a), connect(b)
	if got := call(first, "quipu_get", map[string]any{"version": "client-tools/v1", "id": saved.Receipt.ID}); !bytes.Contains(got, []byte(atom)) {
		t.Fatal("network client cannot read local atom")
	}
	envelope := map[string]any{"envelope_version": 1, "event_id": "test-device-marker", "event_type": "client.note/2", "actor": map[string]string{"kind": "agent", "id": "test-device", "authority": "asserted"}, "occurred_at": time.Now().UTC().Format(time.RFC3339Nano), "context_hints": map[string]string{"project": local.ProjectID}, "provenance": map[string]any{"version": 1, "origin": "disposable-colleague-fixture"}, "payload": map[string]string{"text": note, "statement_kind": "observation"}}
	write := call(first, "quipu_write", map[string]any{"version": "client-tools/v1", "envelope": envelope})
	var receipt struct {
		Receipt struct {
			ID     string `json:"receipt_id"`
			Status string
		} `json:"receipt"`
	}
	if json.Unmarshal(write, &receipt) != nil || receipt.Receipt.ID == "" || receipt.Receipt.Status != "admitted" {
		t.Fatal("missing durable network receipt")
	}
	reported := func(s *protocol.ClientSession) {
		t.Helper()
		for _, query := range []string{note, receipt.Receipt.ID} {
			got := call(s, "quipu_notes_search", map[string]any{"version": "client-tools/v1", "query": query, "limit": 8})
			if !bytes.Contains(got, []byte(note)) || !bytes.Contains(got, []byte(receipt.Receipt.ID)) {
				t.Fatal("reported note or receipt lost")
			}
		}
	}
	reported(second)
	envelope["event_id"] = "test-peer-scope"
	envelope["context_hints"] = map[string]string{"project": "unrelated-fixture"}
	negative, err := second.CallTool(ctx, &protocol.CallToolParams{Name: "quipu_write", Arguments: map[string]any{"version": "client-tools/v1", "envelope": envelope}})
	if err != nil || !negative.IsError {
		t.Fatal("another project's write was accepted")
	}
	run("device", "revoke", "--config", shared.Config, "--grant-id", a.Access.GrantID)
	expectDevices(b)
	status(a, 401)
	status(b, 200)
	reported(second)
	first.Close()
	second.Close()
	t.Log("two independent grants, authenticated HTTPS API/MCP, foreign-project refusal, live revocation and remaining-device access passed")
	connection := filepath.Join(root, "home", "test-connection.json")
	snippet := run("connect", "import", "--client", "claude", "--access-file", b.Source, "--connection-file", connection)
	var config struct {
		Servers map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(snippet, &config); err != nil {
		t.Fatal("Claude MCP configuration is invalid")
	}
	entry := config.Servers["quipu3"]
	if entry.Command != binary || len(entry.Args) != 4 || entry.Args[0] != "connect" || entry.Args[1] != "serve" || entry.Args[2] != "--connection-file" || entry.Args[3] != connection {
		t.Fatal("snippet does not launch the imported connection")
	}
	second = stdio(entry.Args...)
	reported(second)
	second.Close()
	run("host", "stop", "--data", data)
	live = false
	check(read("settings", "apply", "--data-dir", data, "--mode", "local", "--autostart=false"), "local")
	after, err := os.Stat(local.Database)
	if err != nil || !os.SameFile(info, after) {
		t.Fatal("underlying database was replaced")
	}
	s = stdio(localArgs...)
	if !bytes.Contains(localSearch(s, atom), []byte(saved.Receipt.ID)) {
		t.Fatal("local atom lost after mode changes")
	}
	t.Logf("network report visible as local working atom=%t", bytes.Contains(localSearch(s, note), []byte(note)))
	list, err := s.ListTools(ctx, nil)
	if err != nil {
		t.Fatal("local MCP tools list failed", err)
	}
	hasNotes := false
	for _, tool := range list.Tools {
		if tool.Name == "quipu_notes_search" {
			hasNotes = true
		}
	}
	lookup := map[string]any{"version": memmcp.ExplicitToolsVersion, "selector": selector, "id": saved.Receipt.ID}
	if !bytes.Contains(call(s, "quipu_get", lookup), []byte(atom)) {
		t.Fatal("local get lost its known atom")
	}
	lookup["id"] = receipt.Receipt.ID
	noteResult, err := s.CallTool(ctx, &protocol.CallToolParams{Name: "quipu_get", Arguments: lookup})
	if err != nil {
		t.Fatal("local receipt lookup failed at transport", err)
	}
	noteRaw, err := json.Marshal(noteResult)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("local tools include quipu_notes_search=%t; local quipu_get by reported receipt returned its text=%t (tool error=%t)", hasNotes, bytes.Contains(noteRaw, []byte(note)), noteResult.IsError)
	s.Close()
	live = true
	check(read(sharedArgs...), "shared")
	run("host", "start", "--data", data)
	status(a, 401)
	status(b, 200)
	second = stdio(entry.Args...)
	reported(second)
	second.Close()
	run("host", "stop", "--data", data)
	live = false
	t.Log("single physical DB, separate device grants, HTTPS API and MCP, scoped refusal, revocation and mode round trip passed on loopback")
	backup := filepath.Join(root, "cold-data")
	if err := os.Rename(data, backup); err != nil {
		t.Fatal("preserve stopped fixture", err)
	}
	// Copy the stopped fixture with its Windows owner and ACL, as required
	// by the documented same-account cold-backup procedure.
	copyData := exec.CommandContext(ctx, "robocopy.exe", backup, data,
		"/E", "/COPY:DATSO", "/DCOPY:DAT", "/R:0", "/W:0")
	if output, err := copyData.CombinedOutput(); err != nil {
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() < 0 || exit.ExitCode() >= 8 {
			t.Fatalf("restore stopped data tree: %v\n%s", err, output)
		}
	}
	if !maps.Equal(colleagueFileHashes(t, data), colleagueFileHashes(t, backup)) {
		t.Fatal("cold restore did not reproduce every original file")
	}
	restored, err := os.Stat(local.Database)
	if err != nil || os.SameFile(info, restored) {
		t.Fatal("cold restore did not replace the physical fixture file")
	}
	check(read("settings", "show", "--data-dir", data), "shared")
	live = true
	run("host", "start", "--data", data)
	status(a, 401)
	status(b, 200)
	second = stdio(entry.Args...)
	reported(second)
	if got := call(second, "quipu_get", map[string]any{"version": "client-tools/v1", "id": saved.Receipt.ID}); !bytes.Contains(got, []byte(atom)) {
		t.Fatal("cold restore lost original Solo atom")
	}
	second.Close()
	run("host", "stop", "--data", data)
	live = false
	t.Log("exact cold data tree reopened at the original endpoint with the existing protected owner/client profile")
}

func colleagueFileHashes(t *testing.T, dir string) map[string][sha256.Size]byte {
	t.Helper()
	hashes := make(map[string][sha256.Size]byte)
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		hashes[rel] = sha256.Sum256(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}
