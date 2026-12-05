package setup

import (
	"bytes"

	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
)

const DevicePackageSchema = "quipu-device-package/v1"

// DevicePackage is a secret-bearing, privately transferred enrollment file.
type DevicePackage struct {
	Schema string `json:"schema"`
	Access Access `json:"access"`
	CAPEM  string `json:"ca_pem"`
}

// DeviceTrust creates a connection-scoped enrollment anchor with the existing
// installation identity. Annual server leaves retain their own validity and
// IP SAN. The distinct CA profile constrains them to this single IP and EKU.
func DeviceTrust(c Config, ip net.IP) ([]byte, error) {
	active, err := readBounded(c.Certificate, 8192)
	if err != nil {
		return nil, err
	}
	leaf, err := listenerIdentity(active, ip)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, domain.Invalid("active listener certificate expired or not yet valid")
	}
	key, err := listenerSigningKey(c.Key, leaf)
	if err != nil {
		return nil, err
	}
	normalized := ip.To16()
	if v4 := ip.To4(); v4 != nil {
		normalized = v4
	}
	identity := sha256.New()
	identity.Write([]byte("Quipu device enrollment CA/v1\x00"))
	identity.Write(leaf.RawSubjectPublicKeyInfo)
	identity.Write(normalized)
	identity.Write([]byte(leaf.NotBefore.UTC().Format(time.RFC3339)))
	serial := new(big.Int).SetBytes(identity.Sum(nil)[:16])
	bits := len(normalized) * 8
	ca := &x509.Certificate{SerialNumber: serial, Subject: leaf.Subject, RawSubject: leaf.RawSubject, SubjectKeyId: leaf.SubjectKeyId,
		NotBefore: leaf.NotBefore, NotAfter: clientgrant.DeviceExpiry(),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedIPRanges: []*net.IPNet{{IP: normalized, Mask: net.CIDRMask(bits, bits)}}}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		return nil, err
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err = ParseDeviceTrust(encoded, ip); err != nil {
		return nil, err
	}
	return encoded, nil
}

// ParseDeviceTrust accepts exactly the once-enrolled CA for this IP. Clients
// put only this anchor in the per-connection pool; normal X.509 verification
// still checks the certificate presented by the listener on every handshake.
func ParseDeviceTrust(raw []byte, ip net.IP) (*x509.Certificate, error) {
	refusal := domain.Invalid("device trust must contain a self-signed enrollment CA for the endpoint IP")
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(rest) != 0 || !bytes.Equal(raw, pem.EncodeToMemory(b)) || ip.To16() == nil || ip.IsUnspecified() {
		return nil, refusal
	}
	ca, err := x509.ParseCertificate(b.Bytes)
	if err != nil || ca.PublicKeyAlgorithm != x509.Ed25519 || !ca.IsCA || !ca.BasicConstraintsValid || !ca.MaxPathLenZero ||
		ca.KeyUsage != x509.KeyUsageCertSign || len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(ca.UnknownExtKeyUsage) != 0 || len(ca.UnhandledCriticalExtensions) != 0 || !ca.NotAfter.Equal(clientgrant.DeviceExpiry()) ||
		!ca.PermittedDNSDomainsCritical || len(ca.PermittedIPRanges) != 1 || !bytes.Equal(ca.RawIssuer, ca.RawSubject) || ca.CheckSignatureFrom(ca) != nil {
		return nil, refusal
	}
	allowed := ca.PermittedIPRanges[0]
	expected := 128
	if ip.To4() != nil {
		expected = 32
	}
	ones, bits := allowed.Mask.Size()
	if bits != expected || ones != bits || !allowed.IP.Equal(ip) || len(ca.IPAddresses)+len(ca.DNSNames)+len(ca.URIs)+len(ca.EmailAddresses) != 0 {
		return nil, refusal
	}
	return ca, nil
}
