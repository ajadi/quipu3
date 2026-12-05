//go:build !windows && !linux

package soloworker

import (
	"context"
	"github.com/ajadi/quipu3/internal/domain"
	"io"
	"os/exec"
)

func runConfined(context.Context, *exec.Cmd, io.Writer, string) (uint64, error) {
	return 0, domain.Fail("not_available", "integrity confinement unsupported on this platform")
}
