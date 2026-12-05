// quipu-solo-integrity is a private process target for the trusted supervisor.
// It has no public operation wire interface or authority to publish a verdict.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/ajadi/quipu3/internal/soloworker"
	"github.com/ajadi/quipu3/internal/store"
)

const transportLimit = 64 << 10

type workerRuntime struct {
	install func() error
	check   func() error
	scan    func(context.Context, io.Reader, store.SoloIntegrityWorkerRequest) (store.SoloIntegrityWorkerResult, error)
}

// parentGate passes the gate byte on and then watches the same pipe. The
// supervisor keeps it open for the worker's whole life, so its end, however
// the supervisor ended, ends the worker: nothing else bounds an orphan.
type parentGate struct {
	pipe  io.Reader
	watch sync.Once
}

func (g *parentGate) Read(p []byte) (int, error) {
	n, err := g.pipe.Read(p)
	if n > 0 && err == nil {
		g.watch.Do(func() {
			go func() {
				var rest [1]byte
				_, _ = g.pipe.Read(rest[:])
				os.Exit(2)
			}()
		})
	}
	return n, err
}

func main() {
	code := run(context.Background(), os.Args[1:], &parentGate{pipe: os.Stdin}, os.Stdout, workerRuntime{
		install: store.InstallSoloIntegrityAllocator,
		check:   store.CheckSoloIntegrityAllocator,
		scan:    store.RunSoloIntegrityWorker,
	})
	os.Exit(code)
}

func run(parent context.Context, args []string, gate io.Reader, output io.Writer, runtime workerRuntime) int {
	// No artifact, request file, SQLite initialization or result work precedes
	// confinement admission. The parent kills/reaps a cancelled gated process.
	if gate == nil || soloworker.AwaitGate(gate) != nil {
		return 2
	}
	// The worker has no duration of its own: the parent bounds it by caller
	// cancellation and decision renewal, and kills/reaps it on either.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if ctx.Err() != nil || len(args) != 2 || args[0] != "--request" || runtime.install == nil || runtime.check == nil || runtime.scan == nil || output == nil {
		return 2
	}
	if runtime.install() != nil {
		return 2
	}
	request, err := readRequest(args[1])
	if err != nil || ctx.Err() != nil {
		return 2
	}
	result, scanErr := runtime.scan(ctx, bytes.NewReader([]byte{1}), request)
	// Check the sticky native latch after scan has closed all connections. Even
	// a recovered allocation refusal invalidates the entire result page.
	allocationErr := runtime.check()
	if scanErr != nil || allocationErr != nil || ctx.Err() != nil {
		return 2
	}
	page, err := json.Marshal(result)
	if err != nil || len(page) > transportLimit || ctx.Err() != nil {
		return 2
	}
	page = append(page, '\n')
	if len(page) > transportLimit {
		return 2
	}
	n, err := output.Write(page)
	if err != nil || n != len(page) || ctx.Err() != nil {
		return 2
	}
	return 0
}

func readRequest(path string) (store.SoloIntegrityWorkerRequest, error) {
	var request store.SoloIntegrityWorkerRequest
	if !filepath.IsAbs(path) {
		return request, os.ErrInvalid
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(resolved) != filepath.Clean(path) {
		return request, os.ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return request, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > transportLimit {
		_ = file.Close()
		return request, os.ErrInvalid
	}
	data, readErr := io.ReadAll(io.LimitReader(file, transportLimit+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) > transportLimit {
		return request, os.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&request); err != nil {
		return request, err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return request, os.ErrInvalid
	}
	return request, nil
}
