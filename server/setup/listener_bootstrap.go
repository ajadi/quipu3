package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

const listenerBootstrapDir = ".listener-bootstrap"

type listenerBootstrap struct {
	Version int               `json:"version"`
	Root    string            `json:"root"`
	Stage   string            `json:"stage"`
	Binding coreconfig.Config `json:"binding"`
	Size    int64             `json:"size"`
	SHA256  string            `json:"sha256"`
}

// Only a completed, synced stage may become the target. Never replace a file
// that appeared concurrently. A lost process leaves no partial final image.
func publishBootstrapFile(stagingDir, target string, data []byte) error {
	id, err := api.NewID()
	if err != nil {
		return err
	}
	temp := filepath.Join(stagingDir, ".publish-"+id)
	if err = privateNew(temp, data); err != nil {
		return err
	}
	defer os.Remove(temp)
	return os.Link(temp, target)
}

func ensureListenerBootstrap(ctx context.Context, root, project, database string) error {
	marker := filepath.Join(root, "server-data.json")
	want, _ := json.Marshal(map[string]string{"schema": "quipu-listener-data/v1", "root": root, "project": project, "database": database})
	work := filepath.Join(root, listenerBootstrapDir)
	// An explicit project/DB path is never an invitation to follow a
	// substituted directory entry out of the protected installation.
	for _, dir := range []string{work, project, filepath.Join(project, ".quipu3"), filepath.Dir(database)} {
		if _, e := os.Lstat(dir); errors.Is(e, os.ErrNotExist) {
			continue
		} else if e != nil {
			return e
		}
		if e := store.EnsureLocalPrivateDir(dir); e != nil {
			return e
		}
	}
	if err := ensureListenerMarker(root, marker, work, want); err != nil {
		return err
	}

	bindingPath := filepath.Join(project, ".quipu3", "config.json")
	receipt := filepath.Join(work, "binding.json")
	// Legacy installations have the v1 marker and their existing v2 project
	// binding. A bare pre-existing database has no proof of its origin.
	if _, err := os.Lstat(receipt); errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(bindingPath); e == nil {
			return resumeLegacyListener(ctx, database, bindingPath)
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if entries, e := os.ReadDir(filepath.Dir(database)); e == nil && len(entries) != 0 {
			return domain.Invalid("unbound database directory is preserved")
		} else if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if err = store.EnsureLocalPrivateDir(work); err != nil {
			return err
		}
		if err = stageListenerStore(ctx, work, root, database, receipt); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := store.EnsureLocalPrivateDir(work); err != nil {
		return err
	}
	raw, err := readBounded(receipt, 16384)
	var plan listenerBootstrap
	if err != nil || domain.DecodeExactJSON(raw, &plan, 16384) != nil || plan.Version != 1 || plan.Root != root ||
		domain.ValidateID(plan.Stage) != nil || !validListenerBinding(plan.Binding, database) ||
		plan.Size <= 0 || len(plan.SHA256) != sha256.Size*2 {
		return domain.Invalid("listener bootstrap receipt is invalid")
	}
	return publishListenerStore(ctx, work, project, database, bindingPath, plan)
}

func markerStageOnly(work string) error {
	entries, err := os.ReadDir(work)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, ok := strings.CutPrefix(e.Name(), ".publish-")
		if !ok {
			id, ok = strings.CutPrefix(e.Name(), ".marker-")
		}
		if !ok || domain.ValidateID(id) != nil || !e.Type().IsRegular() {
			return domain.Invalid("unclaimed listener staging is preserved")
		}
	}
	return nil
}

func ensureListenerMarker(root, marker, work string, want []byte) error {
	info, err := os.Lstat(marker)
	if err == nil {
		if !info.Mode().IsRegular() {
			return domain.Invalid("server data binding cannot be verified")
		}
		got, e := readBounded(marker, 4096)
		if e != nil {
			return e
		}
		if bytes.Equal(got, want) {
			return nil
		}
		// v0.0.1.11 wrote the bootstrap marker directly into an empty root.
		// Only an exact truncated prefix with no data/config to adopt is
		// recoverable. Replace the directory entry, never write through it.
		entries, e := os.ReadDir(root)
		if e != nil {
			return e
		}
		for _, entry := range entries {
			if entry.Name() != filepath.Base(marker) && entry.Name() != listenerBootstrapDir {
				return domain.Invalid("server data binding differs")
			}
		}
		if e = markerStageOnly(work); e != nil {
			return e
		}
		if !bytes.HasPrefix(want, got) {
			return domain.Invalid("server data binding differs")
		}
		if e = store.EnsureLocalPrivateDir(work); e != nil {
			return e
		}
		id, e := api.NewID()
		if e != nil {
			return e
		}
		temp := filepath.Join(work, ".marker-"+id)
		if e = privateNew(temp, want); e != nil {
			return e
		}
		defer os.Remove(temp)
		return os.Rename(temp, marker)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != listenerBootstrapDir || !entry.IsDir() {
			return domain.Invalid("unowned nonempty server data directory is preserved")
		}
	}
	if err = markerStageOnly(work); err != nil {
		return err
	}
	if err = store.EnsureLocalPrivateDir(work); err != nil {
		return err
	}
	if err = publishBootstrapFile(work, marker, want); errors.Is(err, os.ErrExist) {
		got, e := readBounded(marker, 4096)
		if e == nil && bytes.Equal(got, want) {
			return nil
		}
		return domain.Invalid("server data binding differs")
	}
	return err
}

func validListenerBinding(c coreconfig.Config, database string) bool {
	return c.Version == coreconfig.Version && c.Connection.Mode == "local" && c.Connection.Database == database &&
		c.Connection.Endpoint == "" && domain.ValidateID(c.Connection.CoreID) == nil && domain.ValidateID(c.ProjectID) == nil
}

func hashBootstrapStore(path string, size int64) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || (size != 0 && info.Size() != size) {
		return "", 0, domain.Invalid("listener bootstrap database differs")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil {
		return "", 0, err
	}
	if n != info.Size() {
		return "", 0, domain.Invalid("listener bootstrap database changed")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func stageListenerStore(ctx context.Context, work, root, database, receipt string) error {
	id, err := api.NewID()
	if err != nil {
		return err
	}
	stage := filepath.Join(work, id)
	if err = os.Mkdir(stage, 0700); err != nil {
		return err
	}
	if err = store.EnsureLocalPrivateDir(stage); err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()
	source := filepath.Join(stage, "core.db")
	if cli.Run(ctx, []string{"init", "--project", stage, "--db", source}, strings.NewReader(""), io.Discard, io.Discard) != 0 {
		return domain.NotAvailable("staged server initialization failed")
	}
	raw, err := readBounded(filepath.Join(stage, ".quipu3", "config.json"), 4096)
	var c coreconfig.Config
	if err != nil || coreconfig.Decode(raw, &c) != nil || !validListenerBinding(c, source) {
		return domain.Invalid("staged server binding differs")
	}
	// SQLite closed and checkpointed its last connection before CLI init
	// returned. Never publish a main file with outstanding journal sidecars.
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(source + suffix); !errors.Is(e, os.ErrNotExist) {
			return domain.Invalid("staged server database has a sidecar")
		}
	}
	digest, size, err := hashBootstrapStore(source, 0)
	if err != nil {
		return err
	}
	c.Connection.Database = database
	plan := listenerBootstrap{Version: 1, Root: root, Stage: id, Binding: c, Size: size, SHA256: digest}
	raw, err = json.Marshal(plan)
	if err != nil {
		return err
	}
	if err = publishBootstrapFile(work, receipt, raw); errors.Is(err, os.ErrExist) {
		return nil
	}
	keep = err == nil
	return err
}

func publishListenerStore(ctx context.Context, work, project, database, bindingPath string, plan listenerBootstrap) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.EnsureLocalPrivateDir(filepath.Dir(database)); err != nil {
		return err
	}
	image, err := json.MarshalIndent(plan.Binding, "", "  ")
	if err != nil {
		return err
	}
	image = append(image, '\n')
	if _, err = os.Lstat(bindingPath); err == nil {
		raw, e := readBounded(bindingPath, 4096)
		if e != nil || !bytes.Equal(raw, image) {
			return domain.Invalid("listener project binding differs from bootstrap receipt")
		}
		registered, e := store.InspectListenerBinding(ctx, database, plan.Binding.Connection.CoreID, plan.Binding.ProjectID)
		if e == nil && !registered {
			return domain.Invalid("initialized listener project is unavailable")
		}
		return e
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(filepath.Dir(database))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != filepath.Base(database) {
			return domain.Invalid("unbound database directory is preserved")
		}
	}
	stage := filepath.Join(work, plan.Stage)
	if err = store.EnsureLocalPrivateDir(stage); err != nil {
		return err
	}
	source := filepath.Join(stage, "core.db")
	stageInfo, err := os.Lstat(source)
	if err == nil {
		if s, _, e := hashBootstrapStore(source, plan.Size); e != nil || s != plan.SHA256 {
			return domain.Invalid("staged server database differs from bootstrap receipt")
		}
		if err = os.Link(source, database); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		finalInfo, e := os.Lstat(database)
		if e != nil || !os.SameFile(stageInfo, finalInfo) {
			return domain.Invalid("unbound database is preserved")
		}
		if e = os.Remove(source); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sum, _, err := hashBootstrapStore(database, plan.Size)
	if err != nil || sum != plan.SHA256 {
		return domain.Invalid("unbound database differs from bootstrap receipt")
	}
	if err = store.EnsureLocalPrivateDir(filepath.Dir(bindingPath)); err != nil {
		return err
	}
	if err = publishBootstrapFile(work, bindingPath, image); errors.Is(err, os.ErrExist) {
		raw, e := readBounded(bindingPath, 4096)
		if e == nil && bytes.Equal(raw, image) {
			return nil
		}
		return domain.Invalid("listener project binding differs from bootstrap receipt")
	}
	return err
}

func resumeLegacyListener(ctx context.Context, database, bindingPath string) error {
	raw, err := readBounded(bindingPath, 4096)
	var c coreconfig.Config
	if err != nil || coreconfig.Decode(raw, &c) != nil || !validListenerBinding(c, database) {
		return domain.Invalid("existing listener project binding is invalid")
	}
	registered, err := store.InspectListenerBinding(ctx, database, c.Connection.CoreID, c.ProjectID)
	if err != nil || registered {
		return err
	}
	// Recovery of the v0.0.1.11 config-published/registration-pending
	// boundary is only appropriate for a fresh, still-unregistered store.
	return store.ResumeListenerInitialProject(ctx, database, c.Connection.CoreID, c.ProjectID)
}
