// Package setup is an interactive local-owner server setup. It does not open a
// listener, change OS services/firewalls or transmit credentials to a host.
package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/admin"
	"github.com/ajadi/quipu3/server/internal/privatefile"
)

const ConfigSchema = "quipu-server-setup/v1"
const AccessSchema = "quipu-server-access/v1"

type Config struct {
	Schema      string `json:"schema"`
	Project     string `json:"project"`
	Database    string `json:"database"`
	CoreID      string `json:"core_id"`
	ProjectID   string `json:"project_id"`
	Listen      string `json:"listen"`
	Host        string `json:"host"`
	Endpoint    string `json:"endpoint"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// Access is secret-bearing and is saved only as an owner-only file. Never use
// it as an output/diagnostic DTO or as a command-line argument.
type Access struct {
	Schema     string    `json:"schema"`
	Endpoint   string    `json:"endpoint"`
	ProjectID  string    `json:"project_id"`
	ClientID   string    `json:"client_id"`
	ClientKind string    `json:"client_kind"`
	GrantID    string    `json:"grant_id"`
	Expires    time.Time `json:"expires"`
	Token      string    `json:"token"`
}

var tokenFormat = regexp.MustCompile(`^q[cd]g1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$`)

func Endpoint(address string, port int) (string, error) {
	if port < 1 || port > 65535 {
		return "", domain.Invalid("port must be 1..65535")
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/mcp") || strings.ContainsAny(address, "\r\n\t ") || strings.Contains(u.Host, "*") {
		return "", domain.Invalid("an explicit HTTPS server address is required")
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		if e != nil || p != port {
			return "", domain.Invalid("server address and port differ")
		}
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsUnspecified() {
		return "", domain.Invalid("endpoint requires a concrete server address")
	}
	u.Host = net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(port))
	u.Path = "/mcp"
	u.RawPath = ""
	return u.String(), nil
}

func readBounded(path string, max int64) ([]byte, error) {
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Size() > max {
		return nil, domain.Invalid("a bounded regular file is required")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, domain.Invalid("file could not be read")
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}
func privateNew(path string, data []byte) error {
	if store.EnsureLocalPrivateDir(filepath.Dir(path)) != nil {
		return domain.NotAvailable("private output directory unavailable")
	}
	f, e := privatefile.Create(path)
	if e != nil {
		return domain.NotAvailable("output exists or cannot be created")
	}
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		_ = os.Remove(path)
		return domain.NotAvailable("private file publication failed")
	}
	return nil
}

func ReadAccess(path string) (Access, error) {
	var a Access
	b, e := readBounded(path, 8192)
	if e != nil {
		return a, e
	}
	if domain.DecodeExactJSON(b, &a, 8192) != nil {
		return Access{}, domain.Invalid("invalid access package")
	}
	if e = ValidateAccess(a); e != nil {
		return Access{}, e
	}
	return a, nil
}

// ValidateAccess checks an access record regardless of whether it was imported
// alone or inside a device package carrying the installation's public trust.
func ValidateAccess(a Access) error {
	prefix := clientgrant.ActionTokenPrefix
	if a.Expires.Equal(clientgrant.DeviceExpiry()) {
		prefix = clientgrant.DeviceTokenPrefix
	}
	if a.Schema != AccessSchema || !tokenFormat.MatchString(a.Token) || domain.ValidateID(a.GrantID) != nil || domain.ValidateID(a.ProjectID) != nil || !strings.HasPrefix(a.Token, prefix+a.GrantID+".") || !time.Now().Before(a.Expires) || (a.ClientKind != "codex" && a.ClientKind != "claude") {
		return domain.Invalid("invalid or expired access package")
	}
	u, e := url.Parse(a.Endpoint)
	if e != nil {
		return domain.Invalid("invalid access endpoint")
	}
	p, e := strconv.Atoi(u.Port())
	if e != nil {
		return domain.Invalid("access endpoint requires its port")
	}
	normalized, e := Endpoint(a.Endpoint, p)
	if e != nil || normalized != a.Endpoint {
		return domain.Invalid("noncanonical access endpoint")
	}
	return nil
}

// Run prompts only for nonsecret paths/metadata. Issuance reuses the very same
// owner-only CLI entrypoint as `quipu3-server client issue`.
func Run(ctx context.Context, in io.Reader, out, diagnostics io.Writer) int {
	if e := run(ctx, in, out); e != nil {
		_ = json.NewEncoder(diagnostics).Encode(map[string]string{"code": "E_SERVER_SETUP"})
		return 1
	}
	return 0
}
func run(ctx context.Context, in io.Reader, out io.Writer) error {
	s := bufio.NewScanner(io.LimitReader(in, 64<<10))
	s.Buffer(make([]byte, 1024), 8192)
	ask := func(label, def string) (string, error) {
		if _, e := io.WriteString(out, label+" ["+def+"]: "); e != nil {
			return "", e
		}
		if !s.Scan() {
			return "", domain.Invalid("setup input ended")
		}
		v := strings.TrimSpace(s.Text())
		if v == "" {
			v = def
		}
		return v, nil
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	base := filepath.Join(home, "QuipuServer")
	project, e := ask("Server project directory", filepath.Join(base, "project"))
	if e != nil {
		return e
	}
	database, e := ask("Server database file", filepath.Join(base, "data", "core.db"))
	if e != nil {
		return e
	}
	ip, e := ask("Listen IP (no firewall rule is created)", "127.0.0.1")
	if e != nil {
		return e
	}
	if net.ParseIP(ip) == nil {
		return domain.Invalid("numeric listen IP required")
	}
	portText, e := ask("TLS TCP port", "8765")
	if e != nil {
		return e
	}
	port, e := strconv.Atoi(portText)
	if e != nil {
		return domain.Invalid("invalid port")
	}
	address, e := ask("HTTPS server name/address (must match certificate)", "https://"+net.JoinHostPort(ip, portText))
	if e != nil {
		return e
	}
	endpoint, e := Endpoint(address, port)
	if e != nil {
		return e
	}
	u, _ := url.Parse(endpoint)
	cert, e := ask("TLS certificate PEM file", "")
	if e != nil {
		return e
	}
	key, e := ask("TLS private-key PEM file (contents are never prompted)", "")
	if e != nil {
		return e
	}
	for _, p := range []string{project, database, cert, key} {
		if !filepath.IsAbs(p) {
			return domain.Invalid("absolute paths required")
		}
	}
	if _, e = readBounded(key, 64<<10); e != nil {
		return e
	}
	pair, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		return domain.Invalid("TLS material could not be loaded")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname(u.Hostname()) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return domain.Invalid("TLS certificate name or validity mismatch")
	}
	client, e := ask("First separate client ID", "")
	if e != nil {
		return e
	}
	kind, e := ask("Client kind (codex or claude)", "codex")
	if e != nil {
		return e
	}
	if kind != "codex" && kind != "claude" {
		return domain.Invalid("client kind required")
	}
	ttl, e := ask("Grant lifetime (maximum 24h; manual rotation still required)", "1h")
	if e != nil {
		return e
	}
	lifetime, e := time.ParseDuration(ttl)
	if e != nil || lifetime <= 0 || lifetime > 24*time.Hour {
		return domain.Invalid("bounded grant lifetime required")
	}
	confirm, e := ask("Save local server setup and issue read,intake access? (yes/no)", "no")
	if e != nil {
		return e
	}
	if confirm != "yes" {
		return domain.Invalid("setup not confirmed")
	}
	if _, e = store.LocalOwnerRoot(); e != nil {
		return e
	}
	if _, e = os.Lstat(filepath.Join(project, ".quipu3", "config.json")); errors.Is(e, os.ErrNotExist) {
		if _, e = os.Lstat(database); !errors.Is(e, os.ErrNotExist) {
			return domain.Invalid("existing unbound database is not adopted")
		}
		if store.EnsureLocalPrivateDir(filepath.Dir(database)) != nil {
			return domain.NotAvailable("private data directory unavailable")
		}
		if os.MkdirAll(project, 0700) != nil {
			return domain.NotAvailable("project directory unavailable")
		}
		var initOut, initErr bytes.Buffer
		if cli.Run(ctx, []string{"init", "--project", project, "--db", database}, strings.NewReader(""), &initOut, &initErr) != 0 {
			return domain.NotAvailable("server initialization failed")
		}
	} else if e != nil {
		return domain.Invalid("server project could not be inspected")
	}
	owner, e := cli.OpenServerOwner(ctx, project, database, false)
	if e != nil {
		return e
	}
	c := Config{Schema: ConfigSchema, Project: project, Database: database, CoreID: owner.Store.Identity(), ProjectID: strings.TrimPrefix(owner.Project, "project:"), Listen: net.JoinHostPort(ip, strconv.Itoa(port)), Host: u.Host, Endpoint: endpoint, Certificate: cert, Key: key}
	owner.Store.Close()
	root, e := store.LocalOwnerRoot()
	if e != nil {
		return e
	}
	configPath := filepath.Join(root, "server-"+c.CoreID+".json")
	encoded, _ := json.MarshalIndent(c, "", "  ")
	newConfig := false
	if prior, e := readBounded(configPath, 16384); e == nil {
		if !bytes.Equal(bytes.TrimSpace(prior), bytes.TrimSpace(encoded)) {
			return domain.Invalid("existing server setup differs; no overwrite")
		}
	} else if _, e = os.Lstat(configPath); errors.Is(e, os.ErrNotExist) {
		newConfig = true
	} else {
		return domain.Invalid("existing server setup cannot be verified")
	}
	var issued, issuedErr bytes.Buffer
	if admin.Run(ctx, []string{"issue", "--project", project, "--db", database, "--client-id", client, "--actions", "read,intake", "--ttl", ttl}, &issued, &issuedErr) != 0 {
		return domain.NotAvailable("grant issuance failed; stop a running Core or resolve the existing client grant first")
	}
	var r struct {
		File    string    `json:"credential_file"`
		ID      string    `json:"grant_id"`
		Expires time.Time `json:"expires"`
	}
	if json.Unmarshal(issued.Bytes(), &r) != nil {
		return domain.NotAvailable("owner receipt missing")
	}
	revoke := func(cause error) error {
		var a, b bytes.Buffer
		if admin.Run(context.WithoutCancel(ctx), []string{"revoke", "--project", project, "--db", database, "--grant-id", r.ID}, &a, &b) != 0 {
			return domain.NotAvailable("setup failed; explicit revoke required for grant " + r.ID)
		}
		return cause
	}
	raw, e := readBounded(r.File, 4096)
	if e != nil {
		return revoke(e)
	}
	access := Access{Schema: AccessSchema, Endpoint: endpoint, ProjectID: c.ProjectID, ClientID: client, ClientKind: kind, GrantID: r.ID, Expires: r.Expires, Token: strings.TrimSpace(string(raw))}
	bundle, _ := json.Marshal(access)
	bundlePath := filepath.Join(root, "access-"+r.ID+".json")
	if e = privateNew(bundlePath, bundle); e != nil {
		return revoke(e)
	}
	if newConfig {
		if e = privateNew(configPath, append(encoded, '\n')); e != nil {
			return revoke(e)
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{"status": "CONFIGURED_NOT_STARTED", "config_file": configPath, "access_file": bundlePath, "endpoint": endpoint, "expires": r.Expires, "server_started": false, "firewall_changed": false, "automatic_renewal": false})
}

func Serve(ctx context.Context, path string, out io.Writer) error {
	return ServeWithOwnerControl(ctx, path, out, admin.Listen)
}

// ServeWithSemantic is Serve plus the optional RAM-only semantic stage of
// reported-note search over the pinned model files under the absolute
// directory root, as `serve --semantic-artifacts` selects them. Absent,
// altered or loosely protected files leave note search exact-then-lexical.
func ServeWithSemantic(ctx context.Context, path, root string, out io.Writer) error {
	if root == "" {
		return domain.Invalid("semantic artifact directory is required")
	}
	return serveConfig(ctx, path, root, out, admin.Listen)
}

// ServeWithOwnerControl keeps the same server config and authorization engine;
// the separate Windows service composes its explicit local operator boundary.
func ServeWithOwnerControl(ctx context.Context, path string, out io.Writer, control func(context.Context, *cli.ServerOwner) (io.Closer, error)) error {
	return serveConfig(ctx, path, "", out, control)
}

func serveConfig(ctx context.Context, path, semantic string, out io.Writer, control func(context.Context, *cli.ServerOwner) (io.Closer, error)) error {
	b, e := readBounded(path, 16384)
	if e != nil {
		return e
	}
	var c Config
	if domain.DecodeExactJSON(b, &c, 16384) != nil || c.Schema != ConfigSchema {
		return domain.Invalid("invalid server setup file")
	}
	u, e := url.Parse(c.Endpoint)
	if e != nil {
		return domain.Invalid("invalid server endpoint")
	}
	p, e := strconv.Atoi(u.Port())
	if e != nil {
		return domain.Invalid("invalid server port")
	}
	endpoint, e := Endpoint(c.Endpoint, p)
	if e != nil || endpoint != c.Endpoint || u.Host != c.Host {
		return domain.Invalid("server endpoint differs")
	}
	if control == nil {
		return domain.Invalid("local owner control is required")
	}
	args := []string{"--project", c.Project, "--db", c.Database, "--listen", c.Listen, "--host", c.Host, "--tls-cert", c.Certificate, "--tls-key", c.Key}
	if semantic != "" {
		args = append(args, "--semantic-artifacts", semantic)
	}
	return cli.RunReportedNotesServerWithOwner(ctx, args, out, control)
}
