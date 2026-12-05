//go:build linux

package solohost

import (
	"os"
	"os/signal"
	"syscall"
)

// The launcher owns the startup diagnostic pipe and exits after acknowledging
// readiness. A later diagnostic on fd 2 must return EPIPE without stopping the
// detached server. Catch SIGPIPE here so exec'd workers keep the default.
func detachedHostDiagnostics() func() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGPIPE)
	return func() { signal.Stop(signals) }
}
