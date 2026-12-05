package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// CreateListener prepares one private, local server deployment. It never starts
// a listener, changes clients/OS trust/firewall, or issues a client grant.
func CreateListener(ctx context.Context, directory, ip string, port int) (string, Config, error) {
	return CreateListenerAddress(ctx, directory, ip, "", port)
}

// Listen is a socket bind. The concrete server address is a separate TLS/HTTP
// identity; an unspecified bind must never become a connection destination.
func CreateListenerAddress(ctx context.Context, directory, ip, serverIP string, port int) (string, Config, error) {
	var zero Config
	address, identity, problem := ParseListenerInput(ip, serverIP, port)
	if problem == ListenerBindInvalid || problem == ListenerPortInvalid || !filepath.IsAbs(directory) {
		return "", zero, domain.Invalid("a numeric local bind and port 1..65535 are required")
	}
	if problem == ListenerIdentityInvalid {
		return "", zero, domain.Invalid("a concrete server IP is required for HTTPS and TLS; wildcard bind needs an IPv4 server IP")
	}
	directory = filepath.Clean(directory)
	if err := store.EnsureLocalPrivateDir(directory); err != nil {
		return "", zero, err
	}
	project, database := filepath.Join(directory, "project"), filepath.Join(directory, "data", "core.db")
	if err := ensureListenerBootstrap(ctx, directory, project, database); err != nil {
		return "", zero, err
	}
	owner, err := cli.OpenServerOwner(ctx, project, database, false)
	if err != nil {
		return "", zero, err
	}
	c := Config{Schema: ConfigSchema, Project: project, Database: database, CoreID: owner.Store.Identity(), ProjectID: strings.TrimPrefix(owner.Project, "project:")}
	if err = owner.Store.Close(); err != nil {
		return "", zero, err
	}
	c.Certificate, c.Key, err = listenerTLS(directory, identity)
	if err != nil {
		return "", zero, err
	}
	c.Listen = net.JoinHostPort(address.String(), strconv.Itoa(port))
	c.Endpoint, err = Endpoint("https://"+net.JoinHostPort(identity.String(), strconv.Itoa(port)), port)
	if err != nil {
		return "", zero, err
	}
	endpoint, _ := url.Parse(c.Endpoint)
	c.Host = endpoint.Host
	return publishListenerConfig(ctx, c, filepath.Join(directory, "config"))
}

func listenerTLS(root string, ip net.IP) (string, string, error) {
	directory := filepath.Join(root, "tls", listenerIPName(ip))
	if err := store.EnsureLocalPrivateDir(directory); err != nil {
		return "", "", err
	}
	certPath, keyPath := filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "private-key.pem")
	var key ed25519.PrivateKey
	if raw, err := readListenerKey(keyPath); err == nil {
		block, rest := pem.Decode(raw)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return "", "", domain.Invalid("existing TLS key is invalid")
		}
		parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
		var ok bool
		key, ok = parsed.(ed25519.PrivateKey)
		if e != nil || !ok {
			return "", "", domain.Invalid("existing TLS key is unsupported")
		}
	} else if _, err = os.Lstat(keyPath); os.IsNotExist(err) {
		if _, err = os.Lstat(certPath); !os.IsNotExist(err) {
			return "", "", domain.Invalid("existing certificate without its key is preserved")
		}
		_, generated, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return "", "", e
		}
		key = generated
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return "", "", e
		}
		if e = publishBootstrapFile(directory, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); e != nil {
			return "", "", e
		}
	} else {
		return "", "", domain.Invalid("existing TLS key cannot be verified")
	}
	if _, err := os.Lstat(certPath); os.IsNotExist(err) {
		serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e != nil {
			return "", "", e
		}
		now := time.Now().UTC()
		template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Quipu local server"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
		der, e := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
		if e != nil {
			return "", "", e
		}
		if e = publishBootstrapFile(directory, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
			return "", "", e
		}
	} else if err != nil {
		return "", "", domain.Invalid("existing TLS certificate cannot be verified")
	}
	active, err := activeListenerCertificate(certPath, key, ip, time.Now().UTC())
	return active, keyPath, err
}

func listenerIPName(ip net.IP) string {
	sum := sha256.Sum256([]byte(ip.String()))
	return hex.EncodeToString(sum[:16])
}
