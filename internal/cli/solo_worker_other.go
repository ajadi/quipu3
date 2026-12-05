//go:build !windows

package cli

import (
	"github.com/ajadi/quipu3/internal/soloworker"
	"github.com/ajadi/quipu3/internal/store"
)

// soloServeWorkerTrust checks the worker file the way the local-owner rule
// checks the store: owned by the server's user and writable by nobody else.
func soloServeWorkerTrust(cfg *soloworker.Config) error {
	return store.VerifyLocalExecutable(cfg.Executable)
}
