package remoteconn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/setup"
)

func failure(code string) error { return errors.New(code) }

type Config struct {
	Schema     string    `json:"schema"`
	Endpoint   string    `json:"endpoint"`
	ProjectID  string    `json:"project_id"`
	GrantID    string    `json:"grant_id"`
	Expires    time.Time `json:"expires"`
	CAFile     string    `json:"ca_file,omitempty"`
	CAHash     string    `json:"ca_sha256,omitempty"`
	ClientKind string    `json:"client_kind,omitempty"`
	CAPEM      string    `json:"ca_pem,omitempty"`
	Encrypted  []byte    `json:"dpapi"`
}

func Digest(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }

func SecureRead(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || noLinks(path) != nil {
		return nil, failure("E_PRIVATE_FILE")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, failure("E_PRIVATE_FILE")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, failure("E_FILE_READ")
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !os.SameFile(before, i) || !i.Mode().IsRegular() || privateHeld(f) != nil {
		return nil, failure("E_PRIVATE_FILE")
	}
	if i.Size() > max {
		return nil, failure("E_FILE_BOUND")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, failure("E_FILE_BOUND")
	}
	return b, nil
}
func PrivateWrite(path string, b []byte) error {
	if noLinks(path) != nil || store.EnsureLocalPrivateDir(filepath.Dir(path)) != nil {
		return failure("E_PRIVATE_DIRECTORY")
	}
	f, e := openPrivate(path)
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if privateFile(path) != nil {
		return failure("E_PRIVATE_FILE")
	}
	if _, e = f.Write(b); e != nil {
		return failure("E_FILE_WRITE")
	}
	if f.Sync() != nil || f.Close() != nil {
		return failure("E_FILE_SYNC")
	}
	ok = true
	return nil
}

// WritePrivateAtomic publishes a complete, owner-only file at a new local path.
func WritePrivateAtomic(path string, b []byte) error {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || noLinks(path) != nil || store.EnsureLocalPrivateDir(filepath.Dir(path)) != nil {
		return failure("E_PRIVATE_DIRECTORY")
	}
	return writeAtomic(path, b, nil)
}
func Client(c Config) (*http.Client, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	if c.CAPEM != "" {
		if c.CAFile != "" || Digest([]byte(c.CAPEM)) != c.CAHash {
			return nil, failure("E_CA_CHANGED")
		}
		endpoint, err := url.Parse(c.Endpoint)
		if err != nil {
			return nil, failure("E_ENDPOINT")
		}
		cert, err := setup.ParseDeviceTrust([]byte(c.CAPEM), net.ParseIP(endpoint.Hostname()))
		if err != nil {
			return nil, failure("E_CA_CERTIFICATE")
		}
		// The handoff carries this listener's trust anchor. A platform root
		// for the same address cannot replace it.
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		t.TLSClientConfig.RootCAs = roots
	} else if c.CAFile != "" {
		b, e := ReadPublic(c.CAFile, 1<<20)
		if e != nil {
			return nil, e
		}
		if c.CAHash != "" && Digest(b) != c.CAHash {
			return nil, failure("E_CA_CHANGED")
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, failure("E_CA_CERTIFICATE")
		}
		t.TLSClientConfig.RootCAs = roots
	}
	return &http.Client{Transport: t, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return failure("E_REDIRECT") }}, nil
}
func Preflight(ctx context.Context, a setup.Access, ca string) error {
	return preflight(ctx, a, Config{CAFile: ca})
}
func preflight(ctx context.Context, a setup.Access, config Config) error {
	if setup.ValidateAccess(a) != nil || a.Expires.Equal(clientgrant.DeviceExpiry()) != (config.CAPEM != "") {
		return failure("E_ACCESS_PACKAGE")
	}
	c, e := Client(config)
	if e != nil {
		return e
	}
	defer c.CloseIdleConnections()
	u, e := url.Parse(a.Endpoint)
	if e != nil {
		return failure("E_ENDPOINT")
	}
	u.Path = "/v1/capabilities"
	r, e := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewBufferString(`{"version":"remote-client/v1"}`))
	if e != nil {
		return failure("E_ENDPOINT")
	}
	r.Header.Set("Authorization", "Bearer "+a.Token)
	r.Header.Set("Content-Type", "application/json")
	response, e := c.Do(r)
	if e != nil {
		return failure("E_TLS_OR_CONNECTION")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return failure("E_GRANT_OR_ENDPOINT_REJECTED")
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 32769))
	if e != nil || len(b) > 32768 || bytes.Contains(b, []byte(a.Token)) {
		return failure("E_RESPONSE_BOUND_OR_SECRET")
	}
	var meta struct {
		Project string `json:"project"`
		Notes   struct {
			Scope string `json:"scope"`
		} `json:"reported_notes"`
	}
	if json.Unmarshal(b, &meta) != nil || meta.Project != "project:"+a.ProjectID || meta.Notes.Scope != "grant-owner-project" {
		return failure("E_PROJECT_OR_PROFILE_MISMATCH")
	}
	return nil
}
func PrepareImport(ctx context.Context, accessFile, endpoint, kind, ca string) (Config, []byte, error) {
	raw, err := SecureRead(accessFile, 8192)
	if err != nil {
		return Config{}, nil, err
	}
	var a setup.Access
	if domain.DecodeExactJSON(raw, &a, 8192) != nil || setup.ValidateAccess(a) != nil || a.Expires.Equal(clientgrant.DeviceExpiry()) {
		return Config{}, nil, failure("E_ACCESS_PACKAGE")
	}
	if a.Endpoint != endpoint || a.ClientKind != kind {
		return Config{}, nil, failure("E_ACCESS_TARGET_MISMATCH")
	}
	c := Config{Schema: "quipu-remote-connection/v1", Endpoint: a.Endpoint, ProjectID: a.ProjectID, GrantID: a.GrantID, Expires: a.Expires, CAFile: ca}
	if ca != "" {
		b, e := ReadPublic(ca, 1<<20)
		if e != nil {
			return Config{}, nil, e
		}
		c.CAHash = Digest(b)
	}
	return prepareSealed(ctx, a, c)
}
func prepareSealed(ctx context.Context, a setup.Access, c Config) (Config, []byte, error) {
	if err := preflight(ctx, a, c); err != nil {
		return Config{}, nil, err
	}
	sealed, _ := json.Marshal(struct {
		Config Config `json:"config"`
		Token  string `json:"token"`
	}{c, a.Token})
	cipher, e := crypt(sealed, true)
	if e != nil {
		return Config{}, nil, e
	}
	c.Encrypted = cipher
	b, _ := json.Marshal(c)
	if len(b) > 16384 || bytes.Contains(b, []byte(a.Token)) {
		return Config{}, nil, failure("E_SECRET_SERIALIZATION")
	}
	return c, b, nil
}

func Import(ctx context.Context, accessFile, connectionFile, endpoint, kind, ca string) (Config, error) {
	c, b, e := PrepareImport(ctx, accessFile, endpoint, kind, ca)
	if e != nil {
		return Config{}, e
	}
	if e = PrivateWrite(connectionFile, b); e != nil {
		return Config{}, e
	}
	return c, nil
}
func Load(path string) (Config, string, error) {
	var c Config
	b, e := SecureRead(path, 16384)
	if e != nil {
		return c, "", e
	}
	if domain.DecodeExactJSON(b, &c, 16384) != nil || c.Schema != "quipu-remote-connection/v1" || !time.Now().Before(c.Expires) {
		return c, "", failure("E_CONNECTION_EXPIRED_OR_INVALID")
	}
	u, parseErr := url.Parse(c.Endpoint)
	if parseErr != nil {
		return c, "", failure("E_ENDPOINT")
	}
	port, portErr := strconv.Atoi(u.Port())
	endpoint, endpointErr := setup.Endpoint(c.Endpoint, port)
	if portErr != nil || endpointErr != nil || endpoint != c.Endpoint {
		return c, "", failure("E_ENDPOINT")
	}
	plain, e := crypt(c.Encrypted, false)
	if e != nil {
		return c, "", e
	}
	var sealed struct {
		Config Config `json:"config"`
		Token  string `json:"token"`
	}
	if domain.DecodeExactJSON(plain, &sealed, 16384) != nil {
		return c, "", failure("E_CONNECTION_SEAL")
	}
	outer := c
	outer.Encrypted = nil
	left, _ := json.Marshal(outer)
	right, _ := json.Marshal(sealed.Config)
	if !bytes.Equal(left, right) || sealed.Token == "" || c.Expires.Equal(clientgrant.DeviceExpiry()) != (c.CAPEM != "") || strings.HasPrefix(sealed.Token, clientgrant.DeviceTokenPrefix) != (c.CAPEM != "") {
		return c, "", failure("E_CONNECTION_BINDING")
	}
	return c, sealed.Token, nil
}

func ReadPublic(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || noLinks(path) != nil {
		return nil, failure("E_PATH")
	}
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Size() > max {
		return nil, failure("E_FILE_BOUND")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, failure("E_FILE_READ")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, failure("E_FILE_BOUND")
	}
	return b, nil
}

// WriteMetadata is for nonsecret client configuration/instructions only. A
// private temporary file preserves unrelated existing bytes and existing ACLs.
func WriteMetadata(path string, b, previous []byte) error {
	return writeAtomic(path, b, previous)
}

// Write the private temporary in the same directory as the destination so an
// interrupted first write leaves the final connection or snippet unpublished.
func writeAtomic(path string, b, previous []byte) error {
	if noLinks(path) != nil {
		return failure("E_REPARSE_PATH")
	}
	if os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return failure("E_CONFIG_DIRECTORY")
	}
	nonce := make([]byte, 12)
	if _, e := rand.Read(nonce); e != nil {
		return failure("E_RANDOM")
	}
	tmp := filepath.Join(filepath.Dir(path), ".quipu-remote-"+hex.EncodeToString(nonce))
	f, e := openPrivate(tmp)
	if e != nil {
		return e
	}
	defer os.Remove(tmp)
	if _, e = f.Write(b); e != nil {
		f.Close()
		return failure("E_CONFIG_WRITE")
	}
	syncErr := f.Sync()
	if closeErr := f.Close(); syncErr != nil || closeErr != nil {
		return failure("E_CONFIG_SYNC")
	}
	if previous == nil {
		// OS publication is no-replace, even when a conflicting file arrives now.
		return replaceFile(path, tmp, false)
	}
	current, e := ReadPublic(path, 2<<20)
	if e != nil || !bytes.Equal(current, previous) {
		return failure("E_CONFIG_RACE")
	}
	return replaceFile(path, tmp, true)
}
