// Package soloworker supervises the private Solo integrity process. It does not
// authorize artifacts or publish integrity coverage; the store job owns those.
package soloworker

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"

	"github.com/ajadi/quipu3/internal/domain"
)

const MemoryLimit = 536870912
const outputLimit = 64 << 10

// Config is supplied by trusted composition, never decoded from operation wire
// data. Executable must implement AwaitGate before opening SQLite or an artifact.
// Args and Env are fixed worker protocol values, not shell fragments.
type Config struct {
	Executable   string
	Args         []string
	Env          []string
	Staging      string
	CgroupParent string
	BuildProof   *BuildProof
}

// BuildProof pins a receipt accepted by trusted installation, independently
// of the worker directory. Never obtain these digests from operation input or
// by trusting a receipt merely because it sits beside the executable.
type BuildProof struct {
	ReceiptPath   string
	ReceiptSHA256 string
	WorkerSHA256  string
}

type Result struct {
	Output     []byte
	PeakMemory uint64
}

// AwaitGate is the first worker action. EOF or any other byte refuses execution.
func AwaitGate(r io.Reader) error {
	var gate [1]byte
	if _, err := io.ReadFull(r, gate[:]); err != nil {
		return err
	}
	if gate[0] != 1 {
		return errors.New("invalid integrity worker gate")
	}
	return nil
}

// Run has no duration of its own: the caller cancels it to kill and reap the
// worker, for example when the parent's authority renewal fails.
func Run(ctx context.Context, cfg Config) (Result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	release, err := verifyWorkerBuild(ctx, cfg)
	if err != nil {
		return Result{}, err
	}
	defer release()
	return runWorker(ctx, cfg)
}

// runWorker is the transport/confinement layer. Production entry is Run;
// kernel tests exercise this layer with purpose-built helper executables.
func runWorker(ctx context.Context, cfg Config) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// A packaged server without the worker binary still serves everything
	// else; the step that needs it is refused by name and commits nothing.
	if cfg.Executable == "" {
		return Result{}, domain.Fail("not_available", "integrity worker is not installed")
	}
	for _, path := range []string{cfg.Executable, cfg.Staging} {
		if !filepath.IsAbs(path) {
			return Result{}, domain.Invalid("worker paths must be absolute")
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return Result{}, err
		}
		if filepath.Clean(resolved) != filepath.Clean(path) {
			return Result{}, domain.Invalid("worker paths must be resolved trusted paths")
		}
	}
	info, err := os.Stat(cfg.Staging)
	if err != nil {
		return Result{}, err
	}
	if !info.IsDir() {
		return Result{}, domain.Invalid("worker staging must be a directory")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.Command(cfg.Executable, cfg.Args...)
	cmd.Dir = cfg.Staging
	cmd.Env = append([]string(nil), cfg.Env...)
	output := &boundedOutput{}
	cmd.Stdout, cmd.Stderr = output, output
	gate, err := cmd.StdinPipe()
	if err != nil {
		return Result{}, err
	}
	defer gate.Close()
	peak, err := runConfined(ctx, cmd, gate, cfg.CgroupParent)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if output.overflow {
		return Result{}, domain.Fail("backpressure", "integrity worker response exceeds bound")
	}
	return Result{Output: append([]byte(nil), output.data...), PeakMemory: peak}, nil
}

type boundedOutput struct {
	mu       sync.Mutex
	data     []byte
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := outputLimit - len(b.data)
	if len(p) > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	b.data = append(b.data, p...)
	return n, nil // Drain the pipe without retaining unbounded child diagnostics.
}
