package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// OpenOwned is the direct-local entry point. It holds an OS lock for the entire
// Store lifetime, so callers cannot accidentally become a second SQLite authority.
func OpenOwned(ctx context.Context, path string, create bool) (*Store, error) {
	return openOwned(ctx, path, create, "", "")
}

// OpenLocalOwned records the same stable OS principal that authenticates the
// packaged local-owner server, including its borrowed restore ownership proof.
// No request-supplied principal can enter the diagnostic owner record.
func OpenLocalOwned(ctx context.Context, path string, create bool) (*Store, error) {
	return openLocalOwned(ctx, path, create, "")
}

// OpenLocalOwnedForBinding takes ownership of an existing known Core. A
// nonempty project ID must already be registered before the writable open.
// Owner-only recovery of a previously journaled project registration may
// check the Core alone and perform its stricter registration proof separately.
func OpenLocalOwnedForBinding(ctx context.Context, path, coreID, projectID string) (*Store, error) {
	if domain.ValidateID(coreID) != nil || (projectID != "" && (domain.Scope{Mode: "project", ProjectID: projectID}).Validate() != nil) {
		return nil, domain.Invalid("invalid owner binding")
	}
	root, err := LocalOwnerRoot()
	if err != nil {
		return nil, err
	}
	principal, err := LocalPrincipal()
	if err != nil {
		return nil, err
	}
	return openWithOwnerLeases(ctx, path, false, root, principal, coreID, projectID, nil)
}

// openLocalOwned checks the owner-lock root with the local-owner private
// directory rule before any lock in it is used (TASK-144, 144b): whoever can
// replace that directory can hold or fake the exclusive owner lease. A
// missing root is created private; a loose one is refused, never tightened.
func openLocalOwned(ctx context.Context, path string, create bool, lockRoot string) (*Store, error) {
	principal, err := LocalPrincipal()
	if err != nil {
		return nil, err
	}
	if lockRoot == "" {
		if lockRoot, err = ownerLockRoot(); err != nil {
			return nil, err
		}
	}
	if err = EnsureLocalPrivateDir(lockRoot); err != nil {
		return nil, err
	}
	return openOwned(ctx, path, create, lockRoot, principal)
}

func openOwned(ctx context.Context, path string, create bool, lockRoot, principal string) (*Store, error) {
	var err error
	if lockRoot == "" {
		if lockRoot, err = ownerLockRoot(); err != nil {
			return nil, err
		}
	}
	if principal == "" {
		principal, err = currentPrincipal()
		if err != nil {
			return nil, err
		}
	}
	return openWithOwnerLeases(ctx, path, create, lockRoot, principal, "", "", nil)
}

// ErrOwnerFileBusy means a physical store is held without an attachable
// witness for this SQLite namespace. Callers may retry opening the file.
var ErrOwnerFileBusy = domain.Fail("not_available", "store file is already owned or opening")

// ownedElsewhere is the refusal of a second local authority on one Core.
const ownedElsewhere = "core identity is already owned by a local core"

// ownedElsewhereError carries the identity of the Core the refused store
// file belongs to: the lease is taken on the identity read from the file,
// never on one the caller names.
type ownedElsewhereError struct{ identity string }

func (e *ownedElsewhereError) Error() string { return e.Unwrap().Error() }

func (e *ownedElsewhereError) Unwrap() error {
	return &domain.Error{Code: "not_available", Message: ownedElsewhere}
}

// OwnedElsewhere reports whether err is the refusal of the exclusive owner
// lease, and the identity of the Core that another process of this machine
// holds.
func OwnedElsewhere(err error) (identity string, owned bool) {
	var e *ownedElsewhereError
	if errors.As(err, &e) {
		return e.identity, true
	}
	return "", false
}

// LocalOwnerRoot returns the directory of the local owner leases after the
// local-owner private directory rule has passed on it (created private when
// missing, refused when loose). Whoever can add a file there can hold the
// exclusive owner lease, so the ability to add one is the local owner's
// authority itself; the packaged server's local channel relies on that.
func LocalOwnerRoot() (string, error) {
	root, err := ownerLockRoot()
	if err != nil {
		return "", err
	}
	if err = EnsureLocalPrivateDir(root); err != nil {
		return "", err
	}
	return root, nil
}

func ownerLockRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", domain.Fail("not_available", "local Core ownership path is unavailable")
	}
	return filepath.Join(home, ".quipu3", "owners"), nil
}

type ownerLock struct {
	file     *os.File
	physical *ownerLock
	source   *ownerLock // held only after this physical store passed quarantine and initialization
}

type ownerRecord struct {
	CoreID    string `json:"core_id"`
	Principal string `json:"principal"`
	PID       int    `json:"pid"`
	Acquired  string `json:"acquired_at"`
}

func acquireOwnerLock(root, identity, principal string) (*ownerLock, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(root, identity+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	locked, err := tryLockFile(file)
	if err != nil {
		file.Close()
		return nil, err
	}
	if !locked {
		file.Close()
		return nil, &ownedElsewhereError{identity: identity}
	}
	record, err := json.Marshal(ownerRecord{CoreID: identity, Principal: principal, PID: os.Getpid(), Acquired: time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		err = file.Truncate(0)
	}
	if err == nil {
		_, err = file.Seek(0, 0)
	}
	if err == nil {
		_, err = file.Write(append(record, '\n'))
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		_ = unlockFile(file)
		_ = file.Close()
		return nil, err
	}
	return &ownerLock{file: file}, nil
}

func (lock *ownerLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	sourceErr := lock.source.Close()
	unlockErr := unlockFile(lock.file)
	closeErr := lock.file.Close()
	lock.file = nil
	return errors.Join(sourceErr, unlockErr, closeErr, lock.physical.Close())
}

func currentPrincipal() (string, error) {
	u, err := user.Current()
	if err != nil || (u.Uid == "" && u.Username == "") {
		return "", domain.Fail("not_available", "current OS principal is unavailable")
	}
	return u.Uid + ":" + u.Username, nil
}
