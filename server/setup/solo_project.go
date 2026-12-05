package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// InitializeSoloProject runs inside the new settings owner's already claimed
// directory. Both transports use the binding produced by this bootstrap. It
// neither creates a TLS key nor opens a network listener.
func InitializeSoloProject(ctx context.Context, directory string) (Config, error) {
	var c Config
	if !filepath.IsAbs(directory) {
		return c, domain.Invalid("absolute owner directory required")
	}
	if err := store.EnsureLocalPrivateDir(directory); err != nil {
		return c, err
	}
	project, db := filepath.Join(directory, "project"), filepath.Join(directory, "data", "core.db")
	if _, e := os.Lstat(filepath.Join(project, ".quipu3", "config.json")); e == nil {
		// Our initializer publishes its private bootstrap receipt before the
		// project config. A legacy .11 project cannot be an interrupted claim.
		if _, e = os.Lstat(filepath.Join(directory, listenerBootstrapDir, "binding.json")); e != nil {
			return c, domain.Invalid("legacy project cannot be adopted by Solo settings")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return c, e
	}
	if err := ensureListenerBootstrap(ctx, directory, project, db); err != nil {
		return c, err
	}
	owner, err := cli.OpenServerOwner(ctx, project, db, true)
	if err != nil {
		return c, err
	}
	c = Config{Schema: ConfigSchema, Project: project, Database: db, CoreID: owner.Store.Identity(), ProjectID: strings.TrimPrefix(owner.Project, "project:")}
	return c, owner.Store.Close()
}

// CheckSoloBinding checks the existing local project without competing with
// its running stdio or HTTPS owner. The serving process proves its DB lease.
func CheckSoloBinding(directory, core, projectID string) (Config, error) {
	var c Config
	project, db := filepath.Join(directory, "project"), filepath.Join(directory, "data", "core.db")
	if !filepath.IsAbs(directory) || domain.ValidateID(core) != nil || domain.ValidateID(projectID) != nil {
		return c, domain.Invalid("invalid Solo binding")
	}
	raw, err := readBounded(filepath.Join(project, ".quipu3", "config.json"), 4096)
	var b coreconfig.Config
	if err != nil || coreconfig.Decode(raw, &b) != nil || !validListenerBinding(b, db) || b.Connection.CoreID != core || b.ProjectID != projectID {
		return c, domain.Invalid("Solo project binding differs")
	}
	return Config{Schema: ConfigSchema, Project: project, Database: db, CoreID: core, ProjectID: projectID}, nil
}

// BoundSoloListener reuses the .12 signing-key verification and renewal.
// It never opens SQLite, even when resolving an export for a running host.
func BoundSoloListener(ctx context.Context, directory, core, projectID, listen, peer string, port int) (string, Config, error) {
	c, err := CheckSoloBinding(directory, core, projectID)
	if err != nil {
		return "", c, err
	}
	address, identity, problem := ParseListenerInput(listen, peer, port)
	if problem != ListenerInputValid {
		return "", Config{}, domain.Invalid("invalid shared listener address")
	}
	anchor := filepath.Join(directory, "origins", listenerIPName(identity)+".pem")
	if _, e := os.Lstat(anchor); !errors.Is(e, os.ErrNotExist) {
		if e = verifySoloOrigin(directory, identity); e != nil {
			return "", Config{}, e
		}
	}
	c.Certificate, c.Key, err = listenerTLS(directory, identity)
	if err != nil {
		return "", Config{}, err
	}
	origin, e := readBounded(filepath.Join(filepath.Dir(c.Key), "certificate.pem"), 8192)
	if e != nil {
		return "", Config{}, e
	}
	if e = store.EnsureLocalPrivateDir(filepath.Dir(anchor)); e != nil {
		return "", Config{}, e
	}
	if _, e = os.Lstat(anchor); errors.Is(e, os.ErrNotExist) {
		if e = publishBootstrapFile(filepath.Dir(anchor), anchor, origin); e != nil && !errors.Is(e, os.ErrExist) {
			return "", Config{}, e
		}
	}
	if e = verifySoloOrigin(directory, identity); e != nil {
		return "", Config{}, e
	}
	c, err = soloListenerAddress(c, address, identity, port)
	if err != nil {
		return "", Config{}, err
	}
	return publishListenerConfig(ctx, c, filepath.Join(directory, "config"))
}

func verifySoloOrigin(directory string, ip net.IP) error {
	name := listenerIPName(ip)
	origin, e := readBounded(filepath.Join(directory, "tls", name, "certificate.pem"), 8192)
	if e != nil {
		return e
	}
	witness, e := readBounded(filepath.Join(directory, "origins", name+".pem"), 8192)
	if e != nil || !bytes.Equal(origin, witness) {
		return domain.Invalid("owned listener TLS origin differs or is missing")
	}
	_, e = listenerIdentity(origin, ip)
	return e
}

func VerifySoloOrigin(directory, listen, peer string, port int) error {
	_, ip, why := ParseListenerInput(listen, peer, port)
	if why != ListenerInputValid {
		return domain.Invalid("invalid listener identity")
	}
	return verifySoloOrigin(directory, ip)
}

func soloListenerAddress(c Config, address, identity net.IP, port int) (Config, error) {
	c.Listen = net.JoinHostPort(address.String(), strconv.Itoa(port))
	var err error
	c.Endpoint, err = Endpoint("https://"+net.JoinHostPort(identity.String(), strconv.Itoa(port)), port)
	if err != nil {
		return Config{}, err
	}
	endpoint, _ := url.Parse(c.Endpoint)
	c.Host = endpoint.Host
	return c, nil
}

// CurrentSoloListener resolves only the already published, content-addressed
// config for this period. Device commands can use it without writing a key,
// issuing a cert, opening SQLite or starting a process.
func CurrentSoloListener(directory, core, projectID, listen, peer string, port int) (string, Config, error) {
	c, err := CheckSoloBinding(directory, core, projectID)
	if err != nil {
		return "", Config{}, err
	}
	address, identity, why := ParseListenerInput(listen, peer, port)
	if why != ListenerInputValid {
		return "", Config{}, domain.Invalid("invalid listener identity")
	}
	if err = verifySoloOrigin(directory, identity); err != nil {
		return "", Config{}, err
	}
	tlsDir := filepath.Join(directory, "tls", listenerIPName(identity))
	c.Certificate = filepath.Join(tlsDir, "certificate.pem")
	c.Key = filepath.Join(tlsDir, "private-key.pem")
	raw, err := readBounded(c.Certificate, 8192)
	if err != nil {
		return "", Config{}, err
	}
	origin, err := listenerIdentity(raw, identity)
	if err != nil {
		return "", Config{}, err
	}
	now := time.Now()
	if now.Before(origin.NotBefore) {
		return "", Config{}, domain.Invalid("certificate not yet active")
	}
	if !now.Before(origin.NotAfter) {
		original := raw
		start := origin.NotAfter.Add(now.Sub(origin.NotAfter) / listenerCertificateLifetime * listenerCertificateLifetime)
		c.Certificate = filepath.Join(tlsDir, fmt.Sprintf("certificate-%d.pem", start.Unix()))
		raw, err = readBounded(c.Certificate, 8192)
		if err != nil {
			return "", Config{}, err
		}
		active, e := listenerIdentity(raw, identity)
		if e != nil || now.Before(active.NotBefore) || !PriorListenerTrust(original, raw, identity) || !active.NotAfter.Equal(start.Add(listenerCertificateLifetime)) {
			return "", Config{}, domain.Invalid("published listener certificate differs")
		}
	}
	c, err = soloListenerAddress(c, address, identity, port)
	if err != nil {
		return "", Config{}, err
	}
	path, image, err := encodedListenerConfig(c, filepath.Join(directory, "config"))
	if err != nil {
		return "", Config{}, err
	}
	raw, err = readBounded(path, 16384)
	if err != nil || !bytes.Equal(raw, image) {
		return "", Config{}, domain.Invalid("current listener configuration is unavailable")
	}
	return path, c, nil
}
