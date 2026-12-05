// Package solosettings owns the data binding and transport choice for the
// colleague edition. The Windows host remains a process of this same owner.
package solosettings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

const schema = "quipu-solo-user-settings/v1"
const markerFile = "solo-installation.json"
const settingsFile = "solo-settings.json"
const pendingFile = "solo-settings-pending.json"
const projectFile = "solo-project.json"
const firstStage = ".solo-first-claim"

type projectSeal struct {
	Installation string `json:"installation"`
	Core         string `json:"core"`
	Project      string `json:"project"`
}

func checkSeal(c Config) (bool, error) {
	_, e := store.VerifiedLocalFileID(c.Database())
	if e != nil {
		return false, e
	}
	path := filepath.Join(c.Data, projectFile)
	if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
		// A clean first launch can exit after saving the local project but
		// before sealing it. No other configuration is a first-launch state.
		if c.Options != defaults() {
			return false, errors.New("existing project identity receipt is missing")
		}
		return false, nil
	}
	want := projectSeal{c.InstallID, c.CoreID, c.ProjectID}
	var got projectSeal
	raw, e := remoteconn.SecureRead(path, 8192)
	if e != nil || domain.DecodeExactJSON(raw, &got, 8192) != nil || got != want {
		return false, errors.New("project identity receipt differs")
	}
	return true, nil
}

type Options struct {
	Mode      string `json:"mode"`
	Listen    string `json:"listen"`
	Peer      string `json:"peer"`
	Port      int    `json:"port"`
	Autostart bool   `json:"autostart"`
}

type binding struct {
	Schema    string `json:"schema"`
	Data      string `json:"data"`
	Principal string `json:"owner"`
	InstallID string `json:"install_id"`
}

type Config struct {
	Options
	Schema    string `json:"schema"`
	Data      string `json:"data"`
	Principal string `json:"owner"`
	InstallID string `json:"install_id"`
	CoreID    string `json:"core"`
	ProjectID string `json:"project_id"`
}

func defaults() Options { return Options{Mode: "local", Listen: "0.0.0.0", Port: 8765} }

func cleanRoot(data string) (string, error) {
	if !filepath.IsAbs(data) || strings.HasPrefix(data, `\\`) || strings.ContainsAny(data, "\x00\r\n") {
		return "", errors.New("an absolute local data directory is required")
	}
	data = filepath.Clean(data)
	if filepath.Dir(data) == data {
		return "", errors.New("the volume root cannot be used for data")
	}
	return data, nil
}

func validOptions(o Options) error {
	if o.Port < 1 || o.Port > 65535 || strings.ContainsAny(o.Listen+o.Peer, "\x00\r\n") {
		return errors.New("invalid network settings")
	}
	switch o.Mode {
	case "local":
		if o.Autostart {
			return errors.New("sign-in startup requires shared mode")
		}
	case "shared":
		if _, _, why := setup.ParseListenerInput(o.Listen, o.Peer, o.Port); why != setup.ListenerInputValid {
			return errors.New("choose a numeric bind address, a concrete peer IP and a port from 1 through 65535")
		}
	default:
		return errors.New("choose local or shared mode")
	}
	return nil
}

func (c Config) ownerRoot() string { return filepath.Join(c.Data, "owner") }
func (c Config) Project() string   { return filepath.Join(c.ownerRoot(), "project") }
func (c Config) Database() string  { return filepath.Join(c.ownerRoot(), "data", "core.db") }

// readMarker never adopts pre-existing content, including .11/.12's own
// server marker and store. The new edition must claim an empty location.
func readMarker(data string) (binding, bool, error) {
	var b binding
	info, err := os.Lstat(data)
	if errors.Is(err, os.ErrNotExist) {
		return b, false, nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return b, false, errors.New("data path is not an owned directory")
	}
	if err = store.EnsureLocalPrivateDir(data); err != nil {
		return b, false, err
	}
	path := filepath.Join(data, markerFile)
	if _, err = os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(data)
		if err != nil {
			return b, false, err
		}
		if len(entries) == 1 && entries[0].Name() == firstStage && entries[0].IsDir() {
			stage := filepath.Join(data, firstStage)
			if e := store.EnsureLocalPrivateDir(stage); e != nil {
				return b, false, e
			}
			left, e := os.ReadDir(stage)
			if e != nil {
				return b, false, e
			}
			for _, entry := range left {
				id, ok := strings.CutPrefix(entry.Name(), ".solo-write-")
				if !ok || domain.ValidateID(id) != nil || !entry.Type().IsRegular() {
					return b, false, errors.New("unknown first-install staging is preserved")
				}
			}
			return b, false, nil
		}
		if len(entries) != 0 {
			return b, false, errors.New("existing data belongs to another installation")
		}
		return b, false, nil
	}
	raw, err := remoteconn.SecureRead(path, 8192)
	if err != nil {
		// A copy that inherited its destination's permissions lands here: the
		// marker must stay private to this user, as Settings created it.
		return binding{}, false, errors.New("the installation marker is not privately owned by this OS user; restore the data folder with its original permissions")
	}
	owner, e := store.LocalPrincipal()
	if e != nil || domain.DecodeExactJSON(raw, &b, 8192) != nil || b.Schema != schema ||
		!(b.Data == data || (runtime.GOOS == "windows" && strings.EqualFold(b.Data, data))) || b.Principal != owner || domain.ValidateID(b.InstallID) != nil {
		return binding{}, false, errors.New("existing installation binding differs")
	}
	return b, true, nil
}

// Probe only the already configured store. Compare physical identity around
// this read, but persist the logical IDs so an exact cold copy can reopen.
func checkRegistration(ctx context.Context, c Config) error {
	return store.VerifySoloProject(ctx, c.Database(), c.CoreID, c.ProjectID)
}

func validateSaved(c Config, b binding) error {
	if c.Schema != b.Schema || c.Data != b.Data || c.InstallID != b.InstallID || c.Principal != b.Principal ||
		domain.ValidateID(c.CoreID) != nil || domain.ValidateID(c.ProjectID) != nil {
		return errors.New("settings do not match this installation")
	}
	return validOptions(c.Options)
}

func checkedProject(c Config) error {
	for _, dir := range []string{c.ownerRoot(), c.Project(), filepath.Join(c.Project(), ".quipu3"), filepath.Dir(c.Database())} {
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("bound Solo directory is missing or substituted")
		}
		if e = store.EnsureLocalPrivateDir(dir); e != nil {
			return e
		}
	}
	_, err := setup.CheckSoloBinding(c.ownerRoot(), c.CoreID, c.ProjectID)
	return err
}

func inspect(data string) (Config, binding, bool, error) {
	data, err := cleanRoot(data)
	if err != nil {
		return Config{}, binding{}, false, err
	}
	c := Config{Options: defaults(), Data: data}
	b, claimed, err := readMarker(data)
	if err != nil || !claimed {
		return c, b, false, err
	}
	path := filepath.Join(data, settingsFile)
	if _, err = os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(filepath.Join(data, projectFile)); !errors.Is(e, os.ErrNotExist) {
			return Config{}, b, false, errors.New("existing installation is missing its owned settings; data was preserved")
		}
		return c, b, false, nil
	}
	c = Config{}
	raw, err := remoteconn.SecureRead(path, 16384)
	if err != nil || domain.DecodeExactJSON(raw, &c, 16384) != nil {
		return Config{}, b, false, errors.New("owned settings are unreadable")
	}
	if err = validateSaved(c, b); err != nil {
		return Config{}, b, false, err
	}
	if _, err = checkSeal(c); err != nil {
		return Config{}, b, false, err
	}
	if err = checkedProject(c); err != nil {
		return Config{}, b, false, err
	}
	return c, b, true, nil
}

// Read returns current committed settings without opening SQLite or starting
// a host. A foreign store or missing installed binding is an error.
func Read(data string) (Config, error) {
	c, _, installed, err := inspect(data)
	if err != nil {
		return Config{}, err
	}
	if !installed {
		return Config{}, errors.New("Solo settings have not been applied")
	}
	return c, nil
}

// LocalProject resolves the fixed target of a user-wide stdio registration.
// Refuse a stopped shared host and incomplete mode transitions as well.
func LocalProject(data string) (string, error) {
	c, b, installed, err := inspect(data)
	if err != nil {
		return "", err
	}
	if !installed || c.Mode != "local" {
		return "", errors.New("choose This computer only in Quipu Solo Settings, or import device access for shared memory")
	}
	_, interrupted, err := pending(c, b)
	if err != nil || interrupted {
		return "", errors.New("open Quipu Solo Settings to finish the interrupted change")
	}
	return c.Project(), nil
}

// LoadShared checks this installation's bound project and resolves the active
// immutable listener configuration. Only expired TLS may need a new generation.
func LoadShared(ctx context.Context, data string) (string, setup.Config, error) {
	c, err := Read(data)
	if err != nil {
		return "", setup.Config{}, err
	}
	if c.Mode != "shared" {
		return "", setup.Config{}, errors.New("sharing is disabled")
	}
	if err = setup.VerifySoloOrigin(c.ownerRoot(), c.Listen, c.Peer, c.Port); err != nil {
		return "", setup.Config{}, err
	}
	return setup.BoundSoloListener(ctx, c.ownerRoot(), c.CoreID, c.ProjectID, c.Listen, c.Peer, c.Port)
}

func CurrentShared(data string) (string, setup.Config, error) {
	c, err := Read(data)
	if err != nil {
		return "", setup.Config{}, err
	}
	if c.Mode != "shared" {
		return "", setup.Config{}, errors.New("sharing is disabled")
	}
	return setup.CurrentSoloListener(c.ownerRoot(), c.CoreID, c.ProjectID, c.Listen, c.Peer, c.Port)
}

func jsonBytes(v any) ([]byte, error) {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return nil, e
	}
	return append(b, '\n'), nil
}

// Atomic publication keeps an incomplete image away from every final name.
// The destination and the staging image are inside the same owner directory.
func publish(path string, v any, replace bool) error {
	return publishFrom(filepath.Dir(path), path, v, replace)
}

func publishFrom(stage, path string, v any, replace bool) error {
	b, e := jsonBytes(v)
	if e != nil {
		return e
	}
	id, e := api.NewID()
	if e != nil {
		return e
	}
	tmp := filepath.Join(stage, ".solo-write-"+id)
	if e = remoteconn.PrivateWrite(tmp, b); e != nil {
		return e
	}
	defer os.Remove(tmp)
	if replace {
		return os.Rename(tmp, path)
	}
	if e = moveNew(tmp, path); errors.Is(e, os.ErrExist) {
		got, err := remoteconn.SecureRead(path, 65536)
		if err == nil && bytes.Equal(got, b) {
			return nil
		}
	}
	return e
}

func claim(ctx context.Context, data string, b binding) (Config, error) {
	if b.InstallID == "" {
		if err := store.EnsureLocalPrivateDir(data); err != nil {
			return Config{}, err
		}
		if _, claimed, err := readMarker(data); err != nil || claimed {
			if err == nil {
				err = errors.New("settings owner changed during setup")
			}
			return Config{}, err
		}
		id, err := api.NewID()
		if err != nil {
			return Config{}, err
		}
		owner, err := store.LocalPrincipal()
		if err != nil {
			return Config{}, err
		}
		b = binding{schema, data, owner, id}
		stage := filepath.Join(data, firstStage)
		if err = store.EnsureLocalPrivateDir(stage); err != nil {
			return Config{}, err
		}
		if err = publishFrom(stage, filepath.Join(data, markerFile), b, false); err != nil {
			return Config{}, err
		}
		// Any interrupted temporary is inert and remains private.
		_ = os.Remove(stage)
	}
	// A resumed Windows selection may spell the same path differently.
	// Keep the original spelling sealed into the project configuration.
	data = b.Data
	c := Config{Options: defaults(), Schema: schema, Data: data, Principal: b.Principal, InstallID: b.InstallID}
	base, err := setup.InitializeSoloProject(ctx, c.ownerRoot())
	if err != nil {
		return Config{}, err
	}
	c.CoreID, c.ProjectID = base.CoreID, base.ProjectID
	return c, publish(filepath.Join(data, settingsFile), c, false)
}

func backup(data string, c Config) error {
	image, err := jsonBytes(c)
	if err != nil {
		return err
	}
	original, err := remoteconn.SecureRead(filepath.Join(data, settingsFile), 16384)
	if err != nil || !bytes.Equal(image, original) {
		return errors.New("settings changed outside the wizard; existing file preserved")
	}
	dir := filepath.Join(data, "settings-history")
	if err = store.EnsureLocalPrivateDir(dir); err != nil {
		return err
	}
	return publish(filepath.Join(dir, fmt.Sprintf("settings-%s.json", remoteconn.Digest(original))), c, false)
}
