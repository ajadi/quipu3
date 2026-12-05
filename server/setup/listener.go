package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// ConfigureListener derives a new private server configuration from an existing
// valid one. The original, database, TLS files and grants are never modified.
// The returned path is the actual input for the existing serve-config launcher.
func ConfigureListener(ctx context.Context, source, directory, ip string, port int) (string, Config, error) {
	var c Config
	if err := ctx.Err(); err != nil {
		return "", c, err
	}
	address := net.ParseIP(ip)
	if address == nil || port < 1 || port > 65535 || !filepath.IsAbs(source) || !filepath.IsAbs(directory) {
		return "", c, domain.Invalid("explicit server config, numeric listen IP and port 1..65535 required")
	}
	raw, err := readBounded(source, 16384)
	if err != nil || domain.DecodeExactJSON(raw, &c, 16384) != nil || c.Schema != ConfigSchema {
		return "", Config{}, domain.Invalid("existing server configuration is required")
	}
	if domain.ValidateID(c.CoreID) != nil || domain.ValidateID(c.ProjectID) != nil {
		return "", Config{}, domain.Invalid("server configuration identity is invalid")
	}
	for _, p := range []string{c.Project, c.Database, c.Certificate, c.Key} {
		if !filepath.IsAbs(p) {
			return "", Config{}, domain.Invalid("server configuration paths must be absolute")
		}
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return "", Config{}, domain.Invalid("server endpoint is invalid")
	}
	oldPort, err := strconv.Atoi(u.Port())
	if err != nil {
		return "", Config{}, domain.Invalid("server endpoint port is invalid")
	}
	canonical, err := Endpoint(c.Endpoint, oldPort)
	if err != nil || canonical != c.Endpoint || u.Host != c.Host {
		return "", Config{}, domain.Invalid("existing server endpoint and Host differ")
	}
	oldIP, oldBindPort, err := net.SplitHostPort(c.Listen)
	if err != nil || net.ParseIP(oldIP) == nil || oldBindPort != strconv.Itoa(oldPort) {
		return "", Config{}, domain.Invalid("existing server listen address is invalid")
	}
	pair, err := tls.LoadX509KeyPair(c.Certificate, c.Key)
	if err != nil || len(pair.Certificate) == 0 {
		return "", Config{}, domain.Invalid("existing TLS material is required")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(u.Hostname()) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return "", Config{}, domain.Invalid("existing TLS identity is invalid")
	}
	c.Listen = net.JoinHostPort(address.String(), strconv.Itoa(port))
	c.Endpoint, err = Endpoint("https://"+net.JoinHostPort(u.Hostname(), strconv.Itoa(port)), port)
	if err != nil {
		return "", Config{}, err
	}
	endpoint, _ := url.Parse(c.Endpoint)
	c.Host = endpoint.Host
	return publishListenerConfig(ctx, c, directory)
}

func publishListenerConfig(ctx context.Context, c Config, directory string) (string, Config, error) {
	path, encoded, err := encodedListenerConfig(c, directory)
	if err != nil {
		return "", Config{}, err
	}
	if err = store.EnsureLocalPrivateDir(directory); err != nil {
		return "", Config{}, err
	}
	if prior, e := readBounded(path, 16384); e == nil {
		if !bytes.Equal(prior, encoded) {
			return "", Config{}, domain.Invalid("owned server configuration differs")
		}
		return path, c, nil
	} else if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return "", Config{}, domain.Invalid("owned server configuration cannot be verified")
	}
	if err = ctx.Err(); err != nil {
		return "", Config{}, err
	}
	if err = publishBootstrapFile(directory, path, encoded); errors.Is(err, os.ErrExist) {
		prior, e := readBounded(path, 16384)
		if e == nil && bytes.Equal(prior, encoded) {
			return path, c, nil
		}
		return "", Config{}, domain.Invalid("owned server configuration differs")
	} else if err != nil {
		return "", Config{}, err
	}
	return path, c, nil
}

func encodedListenerConfig(c Config, directory string) (string, []byte, error) {
	encoded, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", nil, err
	}
	encoded = append(encoded, '\n')
	sum := sha256.Sum256(encoded)
	return filepath.Join(directory, "server-"+hex.EncodeToString(sum[:])+".json"), encoded, nil
}
