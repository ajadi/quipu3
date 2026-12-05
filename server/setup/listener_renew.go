package setup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// The original, privately owned self-signed certificate and signing key remain
// the installation identity. New certificates change only their validity and
// serial. Deterministic Ed25519 signatures let an operator export the exact
// next certificate before a running listener switches to it.
const listenerCertificateLifetime = 365 * 24 * time.Hour

func readListenerKey(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 8192 {
		return nil, domain.Invalid("invalid private listener key file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	held, err := file.Stat()
	if err != nil || !os.SameFile(before, held) || !listenerKeyIsPrivate(file, held) {
		return nil, domain.Invalid("listener key owner or read permissions cannot be verified")
	}
	b, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || int64(len(b)) != held.Size() || len(b) > 8192 {
		return nil, domain.Invalid("listener key changed during read")
	}
	return b, nil
}

func listenerIdentity(raw []byte, ip net.IP) (*x509.Certificate, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || !bytes.HasPrefix(raw, pem.EncodeToMemory(b)) || len(bytes.TrimSpace(rest)) != 0 {
		return nil, domain.Invalid("listener certificate PEM is invalid")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil || c.PublicKeyAlgorithm != x509.Ed25519 || !c.IsCA || !c.BasicConstraintsValid || len(c.UnhandledCriticalExtensions) != 0 ||
		c.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign ||
		len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(c.IPAddresses) != 1 || !ip.Equal(c.IPAddresses[0]) || len(c.DNSNames)+len(c.URIs)+len(c.EmailAddresses) != 0 ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil || !c.NotAfter.After(c.NotBefore) {
		return nil, domain.Invalid("listener TLS identity cannot be verified")
	}
	return c, nil
}

func successorCertificate(anchor *x509.Certificate, key ed25519.PrivateKey, start time.Time) ([]byte, error) {
	end := start.UTC().Add(listenerCertificateLifetime)
	sum := sha256.Sum256([]byte(fmt.Sprintf("Quipu listener certificate/v1/%x/%d", anchor.RawSubjectPublicKeyInfo, end.Unix())))
	tpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(sum[:16]), Subject: anchor.Subject, RawSubject: anchor.RawSubject,
		NotBefore: start.Add(-24 * time.Hour), NotAfter: end, IPAddresses: anchor.IPAddresses,
		SubjectKeyId: anchor.SubjectKeyId, KeyUsage: anchor.KeyUsage, ExtKeyUsage: anchor.ExtKeyUsage,
		ExtraExtensions: anchor.Extensions, // Preserve all original certificate policy and key identifiers verbatim.
		IsCA:            true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func activeListenerCertificate(origin string, key ed25519.PrivateKey, ip net.IP, now time.Time) (string, error) {
	b, err := readBounded(origin, 8192)
	if err != nil {
		return "", err
	}
	c, err := listenerIdentity(b, ip)
	if err != nil || !key.Public().(ed25519.PublicKey).Equal(c.PublicKey) || now.Before(c.NotBefore) {
		return "", domain.Invalid("existing listener certificate does not match its key, IP or start time")
	}
	if now.Before(c.NotAfter) {
		return origin, nil
	}
	elapsed := now.Sub(c.NotAfter)
	start := c.NotAfter.Add(elapsed / listenerCertificateLifetime * listenerCertificateLifetime)
	b, err = successorCertificate(c, key, start)
	if err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Dir(origin), fmt.Sprintf("certificate-%d.pem", start.Unix()))
	if prior, e := readBounded(path, 8192); e == nil {
		if !bytes.Equal(prior, b) {
			return "", domain.Invalid("listener successor certificate differs")
		}
		return path, nil
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return "", domain.Invalid("listener successor certificate cannot be verified")
	}
	if err = publishBootstrapFile(filepath.Dir(path), path, b); err != nil {
		if prior, e := readBounded(path, 8192); e != nil || !bytes.Equal(prior, b) {
			return "", err
		}
	}
	return path, nil
}

func listenerSigningKey(path string, cert *x509.Certificate) (ed25519.PrivateKey, error) {
	rawKey, err := readListenerKey(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(rawKey)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, domain.Invalid("listener signing key is invalid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return nil, domain.Invalid("listener signing key differs")
	}
	return key, nil
}

// ListenerTrust returns the current and next public pins. Scoped client grants
// live at most 24 hours, so a client holding this pair can cross the annual
// boundary without changing its pinned CA file or granting broader OS trust.
func ListenerTrust(c Config, ip net.IP) ([]byte, time.Time, error) {
	active, err := readBounded(c.Certificate, 8192)
	if err != nil {
		return nil, time.Time{}, err
	}
	cert, err := listenerIdentity(active, ip)
	if err != nil {
		return nil, time.Time{}, err
	}
	key, err := listenerSigningKey(c.Key, cert)
	if err != nil {
		return nil, time.Time{}, err
	}
	next, err := successorCertificate(cert, key, cert.NotAfter)
	if err != nil {
		return nil, time.Time{}, err
	}
	return append(active, next...), cert.NotAfter, nil
}

// PriorListenerTrust approves only the old single-pin .11 export or a bundle
// whose certificates were signed by this installation key for the same IP.
// A newer first certificate indicates a clock rollback and is preserved.
func PriorListenerTrust(prior, current []byte, ip net.IP) bool {
	block, _ := pem.Decode(current)
	if block == nil {
		return false
	}
	now, err := listenerIdentity(pem.EncodeToMemory(block), ip)
	if err != nil {
		return false
	}
	count := 0
	for len(prior) > 0 {
		if !bytes.HasPrefix(prior, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, rest := pem.Decode(prior)
		if block == nil || !bytes.HasPrefix(prior, pem.EncodeToMemory(block)) || count >= 2 {
			return false
		}
		old, err := listenerIdentity(pem.EncodeToMemory(block), ip)
		if err != nil || !bytes.Equal(old.RawSubjectPublicKeyInfo, now.RawSubjectPublicKeyInfo) || !bytes.Equal(old.RawSubject, now.RawSubject) ||
			!slices.EqualFunc(old.Extensions, now.Extensions, func(a, b pkix.Extension) bool {
				return a.Id.Equal(b.Id) && a.Critical == b.Critical && bytes.Equal(a.Value, b.Value)
			}) {
			return false
		}
		if count == 0 && old.NotAfter.After(now.NotAfter) {
			return false
		}
		count++
		prior = rest
	}
	return count > 0
}
