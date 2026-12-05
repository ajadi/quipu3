package solosettings

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/remoteconn"
)

// PublishRestored creates a Solo data folder around a store restored from a
// snapshot: the same layout, binding files and installation marker Settings
// creates for a new store, in local mode, for the local OS owner. data must
// be new or an empty directory. restore publishes the store at the database
// path it is given. Files are published in an order that leaves the folder
// unusable until the marker, the last file, exists; any failure removes
// everything this call created, so nothing is left half-published.
//
// A process killed part way cannot run that removal. The folder it was filling
// carries restorePendingFile from its first moment until just after the marker,
// so the next restore into it can tell an interrupted restore from anyone's
// data: with that file, no marker and nothing but the files this function
// creates, it removes them and restores afresh. Any other non-empty folder,
// and every complete one, is still refused and never touched.
func PublishRestored(ctx context.Context, data, core, project string, restore func(database string) error) (c Config, err error) {
	if restore == nil || domain.ValidateID(core) != nil || domain.ValidateID(project) != nil {
		return Config{}, errors.New("a restore needs a Core, a project and a store publisher")
	}
	if data, err = cleanRoot(data); err != nil {
		return Config{}, err
	}
	lock, err := settingsLock()
	if err != nil {
		return Config{}, err
	}
	defer lock.Close()
	created := false
	switch info, e := os.Lstat(data); {
	case errors.Is(e, os.ErrNotExist):
		if err = os.Mkdir(data, 0o700); err != nil {
			return Config{}, err
		}
		created = true
	case e != nil:
		return Config{}, e
	case !info.IsDir() || info.Mode()&os.ModeSymlink != 0:
		return Config{}, errors.New("the restore data folder is not a directory")
	default:
		entries, e := os.ReadDir(data)
		if e != nil {
			return Config{}, e
		}
		if len(entries) != 0 {
			if err = clearInterruptedRestore(data, entries); err != nil {
				return Config{}, err
			}
		}
	}
	defer func() {
		if err == nil {
			return
		}
		if created {
			err = errors.Join(err, os.RemoveAll(data))
			return
		}
		for _, name := range []string{"owner", markerFile, settingsFile, projectFile, restorePendingFile} {
			err = errors.Join(err, os.RemoveAll(filepath.Join(data, name)))
		}
	}()
	if err = store.EnsureLocalPrivateDir(data); err != nil {
		return Config{}, err
	}
	pendingPath := filepath.Join(data, restorePendingFile)
	if err = publish(pendingPath, restorePending{Schema: restorePendingSchema, CoreID: core}, false); err != nil {
		return Config{}, err
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return Config{}, err
	}
	install, err := api.NewID()
	if err != nil {
		return Config{}, err
	}
	c = Config{Options: defaults(), Schema: schema, Data: data, Principal: principal, InstallID: install, CoreID: core, ProjectID: project}
	for _, dir := range []string{c.ownerRoot(), c.Project(), filepath.Join(c.Project(), ".quipu3"), filepath.Dir(c.Database())} {
		if err = os.Mkdir(dir, 0o700); err != nil {
			return Config{}, err
		}
		if err = store.EnsureLocalPrivateDir(dir); err != nil {
			return Config{}, err
		}
	}
	if err = restore(c.Database()); err != nil {
		return Config{}, err
	}
	projectBinding := coreconfig.Config{Version: coreconfig.Version, ProjectID: project, Connection: coreconfig.Connection{Mode: "local", CoreID: core, Database: c.Database()}}
	if err = publish(filepath.Join(c.Project(), ".quipu3", "config.json"), projectBinding, false); err != nil {
		return Config{}, err
	}
	if err = publish(filepath.Join(data, projectFile), projectSeal{install, core, project}, false); err != nil {
		return Config{}, err
	}
	if err = publish(filepath.Join(data, settingsFile), c, false); err != nil {
		return Config{}, err
	}
	if err = publish(filepath.Join(data, markerFile), binding{schema, data, principal, install}, false); err != nil {
		return Config{}, err
	}
	// The folder must now read exactly as Settings and solo-serve read it.
	read, err := Read(data)
	if err != nil {
		return Config{}, err
	}
	if read != c {
		return Config{}, errors.New("the restored settings do not read back")
	}
	if err = checkRegistration(ctx, c); err != nil {
		return Config{}, err
	}
	// Complete: the folder no longer needs to say it is being filled. A stale
	// file here (the process dying now) is harmless beside the marker.
	_ = os.Remove(pendingPath)
	return c, nil
}

const (
	restorePendingFile   = "solo-restore-pending.json"
	restorePendingSchema = "quipu-solo-restore-pending/v1"
)

// restorePending marks a data folder that a restore is filling.
type restorePending struct {
	Schema string `json:"schema"`
	CoreID string `json:"core_id"`
}

// clearInterruptedRestore decides whether a non-empty folder holds nothing but
// an interrupted restore of this function and, if so, empties it. Everything
// else is refused with the standing message: a folder with a marker is a
// complete restore or an installation, a folder with other files is someone's.
func clearInterruptedRestore(data string, entries []os.DirEntry) error {
	refused := errors.New("the restore data folder must be new or empty: it is never overwritten")
	pending, owned := false, []string{}
	for _, entry := range entries {
		name := entry.Name()
		switch id, temp := strings.CutPrefix(name, ".solo-write-"); {
		case name == restorePendingFile && entry.Type().IsRegular():
			pending = true
		case name == "owner" && entry.IsDir() && entry.Type()&os.ModeSymlink == 0, (name == settingsFile || name == projectFile) && entry.Type().IsRegular():
			owned = append(owned, name)
		case temp && domain.ValidateID(id) == nil && entry.Type().IsRegular():
			owned = append(owned, name)
		default:
			return refused
		}
	}
	if pending {
		raw, err := remoteconn.SecureRead(filepath.Join(data, restorePendingFile), 4096)
		var mark restorePending
		if err != nil || domain.DecodeExactJSON(raw, &mark, 4096) != nil || mark.Schema != restorePendingSchema {
			return refused
		}
	} else if slices.ContainsFunc(owned, func(name string) bool { return !strings.HasPrefix(name, ".solo-write-") }) {
		// Files of a restore without its mark: not provably ours.
		return refused
	}
	for _, name := range append(owned, restorePendingFile) {
		if err := os.RemoveAll(filepath.Join(data, name)); err != nil {
			return errors.Join(refused, err)
		}
	}
	return nil
}
