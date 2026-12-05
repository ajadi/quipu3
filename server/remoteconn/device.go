package remoteconn

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/setup"
)

// ImportDevice verifies the handoff against the live listener before saving a
// Windows-user-bound connection. The default filename is immutable per grant.
func ImportDevice(ctx context.Context, accessFile, dest, kind, expectedEndpoint, caFile string) (string, error) {
	raw, err := SecureRead(accessFile, 16384)
	if err != nil {
		return "", err
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return "", failure("E_ACCESS_PACKAGE")
	}
	var access setup.Access
	var ca string
	switch header.Schema {
	case setup.DevicePackageSchema:
		var handoff setup.DevicePackage
		if domain.DecodeExactJSON(raw, &handoff, 16384) != nil || !handoff.Access.Expires.Equal(clientgrant.DeviceExpiry()) || handoff.CAPEM == "" || len(handoff.CAPEM) > 4096 || caFile != "" {
			return "", failure("E_DEVICE_PACKAGE")
		}
		access = handoff.Access
		ca = handoff.CAPEM
	case setup.AccessSchema:
		if domain.DecodeExactJSON(raw, &access, 8192) != nil || access.Expires.Equal(clientgrant.DeviceExpiry()) {
			return "", failure("E_ACCESS_PACKAGE")
		}
	default:
		return "", failure("E_ACCESS_PACKAGE")
	}
	if setup.ValidateAccess(access) != nil {
		return "", failure("E_ACCESS_PACKAGE")
	}
	if kind != access.ClientKind || expectedEndpoint != "" && access.Endpoint != expectedEndpoint {
		return "", failure("E_ACCESS_TARGET_MISMATCH")
	}
	config := Config{Schema: "quipu-remote-connection/v1", Endpoint: access.Endpoint, ProjectID: access.ProjectID, GrantID: access.GrantID, Expires: access.Expires, ClientKind: kind, CAPEM: ca, CAFile: caFile}
	if ca != "" {
		config.CAHash = Digest([]byte(ca))
	} else if caFile != "" {
		b, err := ReadPublic(caFile, 1<<20)
		if err != nil {
			return "", err
		}
		config.CAHash = Digest(b)
	}
	if dest == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", failure("E_LOCAL_PROFILE")
		}
		dest = filepath.Join(home, ".quipu3", "connections", kind+"-"+access.GrantID+".json")
	}
	if !filepath.IsAbs(dest) {
		return "", failure("E_CONNECTION_PATH")
	}
	// Never replace an unrelated connection on retry, including a concurrent
	// import. A fresh authorization check also detects revoked handoffs.
	_, sealed, err := prepareSealed(ctx, access, config)
	if err != nil {
		return "", err
	}
	if err = WritePrivateAtomic(dest, sealed); err != nil {
		writeErr := err
		if _, statErr := os.Lstat(dest); statErr != nil {
			return "", writeErr
		}
		existing, token, readErr := Load(dest)
		if readErr != nil {
			return "", failure("E_CONNECTION_CONFLICT")
		}
		if existing.Schema != config.Schema || existing.Endpoint != config.Endpoint || existing.ProjectID != config.ProjectID || existing.GrantID != config.GrantID ||
			!existing.Expires.Equal(config.Expires) || existing.ClientKind != kind || existing.CAFile != caFile || existing.CAPEM != ca || existing.CAHash != config.CAHash || token != access.Token {
			return "", failure("E_CONNECTION_CONFLICT")
		}
	}
	return dest, nil
}

// Inbox gives transferred access packages an owner-only destination even on
// systems where ordinary downloads inherit read access for other principals.
func Inbox() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", failure("E_LOCAL_PROFILE")
	}
	dir := filepath.Join(home, ".quipu3", "inbox")
	if err := store.EnsureLocalPrivateDir(dir); err != nil {
		return "", failure("E_PRIVATE_DIRECTORY")
	}
	return dir, nil
}
