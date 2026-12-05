package store

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/soloworker"
)

// soloIntegrityProcessSeam replaces the provisioned worker in tests; nil in production.
var soloIntegrityProcessSeam soloIntegrityJobRunner

// soloIntegrityProcess transports one admitted immutable snapshot page. It does
// not admit a job, authorize physical bytes, or publish coverage. The job owner
// must retain its snapshot/authority lease through this call and validate the
// returned phase against its durable server-owned cursor before publication.
// Config is trusted installation data; request is internal job data, never wire.
func soloIntegrityProcess(parent context.Context, cfg soloworker.Config, request SoloIntegrityWorkerRequest) (result SoloIntegrityWorkerResult, peak uint64, err error) {
	if soloIntegrityProcessSeam != nil {
		return soloIntegrityProcessSeam(parent, cfg, request)
	}
	// Only the caller and the renewing parent bound the worker run.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer func() {
		if err != nil {
			result, peak = SoloIntegrityWorkerResult{}, 0
		}
	}()
	if err = ctx.Err(); err != nil {
		return
	}
	// A packaged server without the worker binary names it; the step commits
	// nothing (TASK-144 144d).
	if cfg.Executable == "" {
		err = domain.Fail("not_available", "integrity worker is not installed")
		return
	}
	if !filepath.IsAbs(cfg.Staging) || !filepath.IsAbs(request.Artifact) || filepath.Clean(filepath.Dir(request.Artifact)) != filepath.Clean(cfg.Staging) {
		err = soloIntegrityScanFailure()
		return
	}
	data, encodeErr := json.Marshal(request)
	if encodeErr != nil || len(data) > 65536 {
		err = soloIntegrityScanFailure()
		return
	}
	file, createErr := os.CreateTemp(cfg.Staging, "integrity-request-*.json")
	if createErr != nil {
		err = createErr
		return
	}
	path := file.Name()
	defer func() {
		if removeErr := os.Remove(path); err == nil && removeErr != nil {
			err = removeErr
		}
	}()
	n, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(data) {
		err = soloIntegrityScanFailure()
		return
	}
	cfg.Args = []string{"--request", path}
	var process soloworker.Result
	process, err = soloworker.Run(ctx, cfg)
	if err != nil {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(process.Output, &fields) != nil {
		err = soloIntegrityScanFailure()
		return
	}
	for _, key := range []string{"findings", "checked_rows", "completed", "pending"} {
		if _, present := fields[key]; !present {
			err = soloIntegrityScanFailure()
			return
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(process.Output))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&result); err != nil {
		return
	}
	var extra any
	if decodeErr := decoder.Decode(&extra); decodeErr != io.EOF {
		err = soloIntegrityScanFailure()
		return
	}
	if result.CheckedRows < 0 || result.CheckedRows > 64 || len(result.Findings) > 64 || len(result.Completed) > 64 || len(result.Pending) > 64 || process.PeakMemory > soloworker.MemoryLimit {
		err = soloIntegrityScanFailure()
		return
	}
	if err = ctx.Err(); err != nil {
		return
	}
	peak = process.PeakMemory
	return
}
