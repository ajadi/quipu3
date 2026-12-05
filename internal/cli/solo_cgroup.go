package cli

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/ajadi/quipu3/internal/domain"
)

// soloServeCgroupEnv names a delegated cgroup v2 directory the owner prepared
// for integrity workers (for example the workers/ child of a
// `systemd-run --user --scope -p Delegate=yes` scope). It only selects where
// workers are confined; the worker still verifies the memory controller and
// ceiling before it runs, and refuses otherwise. Detecting or creating a
// delegated scope automatically is TASK-144 144d part 2.
const soloServeCgroupEnv = "QUIPU_SOLO_CGROUP_PARENT"

func soloServeCgroupParent() (string, error) {
	if runtime.GOOS != "linux" {
		// The Windows worker confines itself with a Job Object (TASK-144h).
		return "", nil
	}
	parent := os.Getenv(soloServeCgroupEnv)
	if parent == "" {
		return "", domain.Fail("not_available", "delegated integrity memory controller unavailable; set "+soloServeCgroupEnv+" to a delegated cgroup v2 directory")
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return "", domain.Invalid(soloServeCgroupEnv + " must be a clean absolute path")
	}
	return parent, nil
}
