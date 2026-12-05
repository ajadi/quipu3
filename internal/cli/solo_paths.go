package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// soloLayout is the private per-store layout of solo-serve (TASK-144, 144d),
// beside the database and outside every name the Store reserves for itself
// (<db>-wal, <db>-shm, restore stages).
type soloLayout struct{ root, integrity, restore, journal string }

// soloServeLayout places the layout under the symlink-resolved store
// directory: the worker and restore require resolved trusted paths, so a
// project reached through a linked ancestor must not compose paths that every
// later step would reject.
func soloServeLayout(db string) (soloLayout, error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(db))
	if err != nil {
		return soloLayout{}, domain.Fail("not_available", "the store directory cannot be resolved")
	}
	root := filepath.Join(dir, filepath.Base(db)+".solo")
	return soloLayout{root: root, integrity: filepath.Join(root, "integrity"), restore: filepath.Join(root, "restore"), journal: filepath.Join(root, "erasure-journal.db")}, nil
}

// soloWorkerEnv bounds the confined worker's Go runtime; the enforced memory
// ceiling is the platform's (cgroup v2 or Job Object), not these values.
var soloWorkerEnv = []string{"GOMAXPROCS=2", "GOMEMLIMIT=384MiB", "GOGC=50"}

// soloServeWorker locates the integrity worker installed beside the running
// quipu3 executable and establishes its trust the platform's way
// (soloServeWorkerTrust). Without a trusted worker, or without an enforceable
// memory ceiling, integrity steps are refused by name; start, report, preview
// and restore still work. The returned reason says which.
func soloServeWorker(staging string) (soloworker.Config, error) {
	none := soloworker.Config{}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return none, domain.Fail("not_available", "the running executable cannot be located")
	}
	name := "quipu-solo-integrity"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	worker := filepath.Join(filepath.Dir(exe), name)
	if _, err = os.Lstat(worker); errors.Is(err, fs.ErrNotExist) {
		return none, domain.Fail("not_available", "integrity worker is not installed")
	}
	cfg := soloworker.Config{Executable: worker, Staging: staging, Env: soloWorkerEnv}
	if err = soloServeWorkerTrust(&cfg); err != nil {
		return none, err
	}
	// Without a cgroup parent the configured worker is still refused, by the
	// confinement layer, with "delegated integrity memory controller
	// unavailable": the step names the missing ceiling, not a missing worker.
	parent, err := soloServeCgroupParent()
	cfg.CgroupParent = parent
	return cfg, err
}
