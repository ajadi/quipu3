// Package embedtest gates tests that need pinned native artifacts — the ONNX
// Runtime library and model files that live under the ignored .local/ tree
// because AGENTS.md forbids committing binaries or weights.
//
// The gate is a strict tri-state, and the third state is the reason it exists:
//
//   - absent: the test skips, naming the exact path and how to obtain it;
//   - absent with QUIPU3_EMBED_ARTIFACTS_REQUIRED=1: fatal, so a verification
//     run cannot quietly degrade into a successful no-op;
//   - present: the sha256 is verified, and a mismatch is ALWAYS fatal, never a
//     skip. Present-but-wrong is precisely what a half-downloaded file or a
//     shadowed library looks like, and it must never pass as "not available".
//
// Locate, which reports instead of gating, keeps the same distinction: a
// present-but-wrong artifact comes back as an error wrapping ErrArtifactCorrupt
// rather than as a plain "not found", so a caller cannot print it as absent.
package embedtest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

// RequiredEnv forces artifact-gated tests to fail rather than skip.
const RequiredEnv = "QUIPU3_EMBED_ARTIFACTS_REQUIRED"

// Artifact is one pinned file under .local/.
type Artifact struct {
	// Name is how the artifact is described in skip and failure messages.
	Name string
	// Rel is the slash-separated path relative to the repository root.
	Rel string
	// SHA256 is the lower-case hex digest the file must have.
	SHA256 string
	// Fetch says how to obtain the file, so a skip is actionable.
	Fetch string
}

var skipped atomic.Int64

// Skipped reports how many artifact-gated checks have skipped so far, so a
// suite can announce it instead of letting a skip pass unnoticed. It counts
// gate calls, not tests: one test may pass more than one gate, and Locate
// passes none.
func Skipped() int { return int(skipped.Load()) }

// ReportSkipped prints the suite's skip census on stderr. It is meant for
// TestMain, after m.Run, and it prints unconditionally: a run in which every
// artifact-gated test skipped must say so out loud, because a skip nobody
// notices is exactly the successful no-op AGENTS.md forbids.
//
// The wording says "checks" because that is what the number is. A census probe
// that called the gate itself would inflate a headline claiming to count
// tests, so the census uses Locate, which does not count.
func ReportSkipped(suite string) {
	fmt.Fprintf(os.Stderr, "EMBED SUITE %s: skipped %d artifact-gated checks\n", suite, Skipped())
}

// Required reports whether artifacts are mandatory for this run.
func Required() bool { return os.Getenv(RequiredEnv) == "1" }

// ORTLibrary is the pinned ONNX Runtime shared library for this platform. The
// second result is false where runtime execution is not verified: only
// linux/amd64 and windows/amd64 are supported here. The acquisition manifest
// additionally pins linux/arm64 and darwin/arm64 artifacts, but they remain
// untested and unsupported.
func ORTLibrary() (Artifact, bool) {
	switch {
	case runtime.GOOS == "windows" && runtime.GOARCH == "amd64":
		return Artifact{
			Name:   "ONNX Runtime 1.20.1 (win-x64)",
			Rel:    ".local/ort/onnxruntime-win-x64-1.20.1/lib/onnxruntime.dll",
			SHA256: "4cb41e89b8bf30578e1dd95e9c40292d61974a4bfcd666409302c4f0c5aa8ce0",
			Fetch:  "run scripts/fetch-embed-artifacts.ps1 -Platform windows/amd64",
		}, true
	case runtime.GOOS == "linux" && runtime.GOARCH == "amd64":
		return Artifact{
			Name:   "ONNX Runtime 1.20.1 (linux-x64)",
			Rel:    ".local/ort/onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1",
			SHA256: "a5faaf78a37590d3fe640f887620e74f6022d34550172b91ad2131bf0ad77d64",
			Fetch:  "run scripts/fetch-embed-artifacts.sh -platform linux/amd64",
		}, true
	}
	return Artifact{}, false
}

// ORTVersion is the version string the pinned library must report at runtime.
const ORTVersion = "1.20.1"

// MiniLMModel is the all-MiniLM-L6-v2 ONNX export. It is a small real model
// used to exercise the native path; it is not the production model, and
// nothing about embedding quality follows from it.
var MiniLMModel = Artifact{
	Name:   "all-MiniLM-L6-v2 ONNX export",
	Rel:    ".local/models/all-MiniLM-L6-v2/model.onnx",
	SHA256: "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452",
	Fetch: "run scripts/fetch-embed-artifacts.sh (Unix) or " +
		"scripts/fetch-embed-artifacts.ps1 (Windows)",
}

// MultilingualE5SmallModel and MultilingualE5SmallTokenizerJSON are the
// revision-pinned candidate artifacts evaluated by TASK-124. They are kept
// local and ignored; the committed manifest records their acquisition source,
// footprint, license, and exact identity.
var MultilingualE5SmallModel = Artifact{
	Name:   "intfloat/multilingual-e5-small ONNX O4 export",
	Rel:    ".local/models/multilingual-e5-small/onnx/model_O4.onnx",
	SHA256: "4654c156f3e4171abc9c716cdb771bf9116455d15ac1aab364aeeede0e3205b0",
	Fetch:  "run scripts/fetch-embed-artifacts.sh -platform linux/amd64 or scripts/fetch-embed-artifacts.ps1 -Platform windows/amd64",
}

var MultilingualE5SmallTokenizerJSON = Artifact{
	Name:   "intfloat/multilingual-e5-small tokenizer.json",
	Rel:    ".local/models/multilingual-e5-small/onnx/tokenizer.json",
	SHA256: "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39",
	Fetch:  "run scripts/fetch-embed-artifacts.sh -platform linux/amd64 or scripts/fetch-embed-artifacts.ps1 -Platform windows/amd64",
}

// GTEMultilingualBaseModel and GTEMultilingualBaseTokenizerJSON are the Solo
// model chosen by the owner on 2026-11-29 (TASK-160): the dynamic INT8 ONNX
// export of Alibaba-NLP/gte-multilingual-base at revision
// 6dde5e2ebcac02a5459a3cf310346901fa1dc8ff and that revision's official
// tokenizer. They are kept local and ignored; the committed manifest records
// their acquisition source, footprint, license and identity.
var GTEMultilingualBaseModel = Artifact{
	Name:   "Alibaba-NLP/gte-multilingual-base dynamic INT8 ONNX export",
	Rel:    ".local/models/gte-multilingual-base/onnx/model_int8.onnx",
	SHA256: "b57b3ecba9e481630776bcf00e93ef05c4df4c9967f2e2cced9f1c37d357847b",
	Fetch:  "run scripts/fetch-embed-artifacts.sh -platform linux/amd64 or scripts/fetch-embed-artifacts.ps1 -Platform windows/amd64",
}

var GTEMultilingualBaseTokenizerJSON = Artifact{
	Name:   "Alibaba-NLP/gte-multilingual-base tokenizer.json",
	Rel:    ".local/models/gte-multilingual-base/tokenizer.json",
	SHA256: "f59925fcb90c92b894cb93e51bb9b4a6105c5c249fe54ce1c704420ac39b81af",
	Fetch:  "run scripts/fetch-embed-artifacts.sh -platform linux/amd64 or scripts/fetch-embed-artifacts.ps1 -Platform windows/amd64",
}

// BGEM3Model and BGEM3ModelData are the external-data ONNX graph and its
// weight sidecar for the candidate evaluated by TASK-028. ONNX Runtime opens
// the graph and resolves model.onnx_data from the same directory, so callers
// must gate both files: a graph without the verified sidecar is not a model
// that may produce evaluation evidence.
var BGEM3Model = Artifact{
	Name:   "BAAI/bge-m3 ONNX graph",
	Rel:    ".local/models/bge-m3/onnx/model.onnx",
	SHA256: "f84251230831afb359ab26d9fd37d5936d4d9bb5d1d5410e66442f630f24435b",
	Fetch:  "install BAAI/bge-m3 at revision 5617a9f61b028005a4858fdac845db406aefb181 and verify the stated SHA-256",
}

var BGEM3ModelData = Artifact{
	Name:   "BAAI/bge-m3 ONNX external-data sidecar",
	Rel:    ".local/models/bge-m3/onnx/model.onnx_data",
	SHA256: "1eebfb28493f67bba03ce0ef64bfdc7fc5a3bd9d7493f818bb1d78cd798416b4",
	Fetch:  "install BAAI/bge-m3 at revision 5617a9f61b028005a4858fdac845db406aefb181 and verify the stated SHA-256",
}

// BGEM3TokenizerJSON is the Hugging Face tokenizer configuration consumed by
// the BGE-M3 adapter. Its precompiled normalizer is part of the model's
// embedding contract, so it is pinned separately from the ONNX graph.
var BGEM3TokenizerJSON = Artifact{
	Name:   "BAAI/bge-m3 ONNX tokenizer.json",
	Rel:    ".local/models/bge-m3/onnx/tokenizer.json",
	SHA256: "6710678b12670bc442b99edc952c4d996ae309a7020c1fa0096dd245c2faf790",
	Fetch:  "install BAAI/bge-m3 at revision 5617a9f61b028005a4858fdac845db406aefb181 and verify the stated SHA-256",
}

// RequireORTLibrary returns the absolute path of the pinned ONNX Runtime
// library, applying the tri-state gate.
func RequireORTLibrary(t testing.TB) string {
	t.Helper()
	art, ok := ORTLibrary()
	if !ok {
		msg := fmt.Sprintf("no ONNX Runtime artifact is pinned for %s/%s", runtime.GOOS, runtime.GOARCH)
		if Required() {
			t.Fatalf("%s is set but %s", RequiredEnv, msg)
		}
		skipped.Add(1)
		t.Skip(msg)
	}
	return Require(t, art)
}

// ErrArtifactCorrupt marks an artifact that is present but does not have the
// pinned sha256. Locate wraps it so that present-but-wrong stays
// distinguishable from absent: the two have opposite meanings — one is a
// machine that has not downloaded the file, the other is a file that is not
// what it claims to be — and collapsing them lets a corrupt artifact be
// reported, and skipped, as "not available".
var ErrArtifactCorrupt = errors.New("artifact is present but does not match its pinned sha256")

// Locate reports the absolute path of an artifact if it is present and
// correct, and an error otherwise, without skipping, failing or touching the
// skip census. It exists for the census test, which must report on the
// artifacts without being counted as one of the tests that went without them.
//
// A digest mismatch returns an error wrapping ErrArtifactCorrupt, which callers
// are expected to treat as fatal regardless of RequiredEnv.
func Locate(a Artifact) (string, error) {
	root, err := repoRoot()
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, filepath.FromSlash(a.Rel))
	info, err := os.Stat(path)
	switch {
	case err != nil:
		return "", err
	case info.IsDir():
		return "", fmt.Errorf("%s is a directory", path)
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	if sum != a.SHA256 {
		return "", fmt.Errorf("%w: %s has sha256 %s, pinned %s", ErrArtifactCorrupt, path, sum, a.SHA256)
	}
	return path, nil
}

// Require returns the absolute path of an artifact, or skips or fails
// according to the tri-state.
func Require(t testing.TB, a Artifact) string {
	t.Helper()
	path := filepath.Join(RepoRoot(t), filepath.FromSlash(a.Rel))
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		msg := fmt.Sprintf("%s is absent at %s\n\tfetch: %s", a.Name, path, a.Fetch)
		if Required() {
			t.Fatalf("%s=1 but %s", RequiredEnv, msg)
		}
		skipped.Add(1)
		t.Skip(msg)
	case err != nil:
		// The file may well be there and merely unreadable. That is a broken
		// artifact, not an absent one, and it must never become a skip.
		t.Fatalf("%s at %s cannot be examined: %v", a.Name, path, err)
	case info.IsDir():
		t.Fatalf("%s at %s is a directory, not a file", a.Name, path)
	}
	sum, err := fileSHA256(path)
	if err != nil {
		// The file is there and unreadable: that is a broken artifact, not an
		// absent one.
		t.Fatalf("%s at %s cannot be read: %v", a.Name, path, err)
	}
	if sum != a.SHA256 {
		t.Fatalf("%s at %s has sha256 %s, pinned %s\n\tthis is never a skip: a wrong artifact produces plausible, unreproducible results",
			a.Name, path, sum, a.SHA256)
	}
	return path
}

// RepoRoot finds the repository root by walking up to the module file, so
// artifact paths do not depend on which package's directory a test runs in.
func RepoRoot(t testing.TB) string {
	t.Helper()
	dir, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod above %s: cannot locate the repository root", dir)
		}
		dir = parent
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
