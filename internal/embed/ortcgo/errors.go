package ortcgo

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
)

// Error kinds. Callers switch on these instead of matching message text; the
// embed layer maps them onto domain codes so internal/domain never learns that
// a native runtime exists.
//
// The first six are the failure modes named by TASK-027's architect section.
// The rest exist because the same section requires the behaviour behind them:
// a typed closed error after Close, a distinguishable cancellation, and two
// process-level faults that are neither the library's nor the model's fault.
const (
	KindLibraryNotFound     = "library_not_found"    // no library at that path, or no OrtGetApiBase in it
	KindVersionMismatch     = "version_mismatch"     // loaded runtime is not the pinned one
	KindModelNotFound       = "model_not_found"      // no readable file at the model path
	KindModelInvalid        = "model_invalid"        // the file exists but ORT refused to load it
	KindSnapshotUnavailable = "snapshot_unavailable" // private temporary storage could not hold the model snapshot
	KindContractMismatch    = "contract_mismatch"    // model I/O, or the caller's tensors, are not what this API can run
	KindRunFailed           = "run_failed"           // inference itself failed
	KindSessionClosed       = "session_closed"       // the session was closed before this call
	KindRunCanceled         = "run_canceled"         // the caller's context ended the run
	KindEnvFailed           = "env_failed"           // the process-wide ORT environment or allocator could not be created
	KindLibraryConflict     = "library_conflict"     // a second, different ORT image in one process
	KindLibraryShadowed     = "library_shadowed"     // the loader mapped an image other than the requested file
)

// Error is the only error type this package returns. Every field is a plain Go
// value: no native pointer is reachable from it, by construction.
type Error struct {
	Kind    string
	Message string
	// Path is the library or model path the call was given.
	Path string
	// Expected, Actual and ImagePath are set for KindVersionMismatch: what was
	// pinned, what the loaded runtime reports, and which file was really
	// mapped. The third is the one that identifies a shadowed library.
	Expected  string
	Actual    string
	ImagePath string
	// Before is set for KindRunCanceled when the context had already ended
	// before the run was handed to ONNX Runtime, as opposed to a run that was
	// terminated in flight. Callers that need the distinction read this field;
	// the two cases must never be told apart by matching message text.
	Before  bool
	wrapped error
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("ortcgo: ")
	b.WriteString(e.Kind)
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.Path != "" {
		b.WriteString(" [path=" + e.Path + "]")
	}
	if e.Expected != "" || e.Actual != "" {
		b.WriteString(" [expected=" + e.Expected + " actual=" + e.Actual + "]")
	}
	if e.ImagePath != "" {
		b.WriteString(" [image=" + e.ImagePath + "]")
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.wrapped }

// KindOf reports the kind of an ortcgo error, or "" for anything else, so
// callers and tests never have to match on message text.
func KindOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// requireVersionPin refuses an empty expectation before anything is loaded. The
// pin is mandatory for the same reason an empty LibraryPath is an error and
// never a fallback: an optional assertion is the one that is off in exactly the
// deployment that needed it, and an unpinned runtime yields plausible,
// unreproducible numbers rather than a failure anyone notices.
func requireVersionPin(expect string) error {
	if expect != "" {
		return nil
	}
	return unpinnedVersion("", "")
}

func unpinnedVersion(actual, imagePath string) *Error {
	return &Error{
		Kind: KindVersionMismatch,
		Message: "Options.ExpectVersion is empty: the ONNX Runtime version must be pinned explicitly, " +
			"because an unpinned runtime is accepted silently and produces plausible, unreproducible numbers",
		Actual:    actual,
		ImagePath: imagePath,
	}
}

// assertVersion is the runtime pinning check, kept as a pure function of
// measured strings so it is tested without any artifact present. An empty
// expectation is refused rather than read as "no pin requested": the measured
// version has to be compared against something for the assertion TASK-069
// requires to exist at all.
func assertVersion(expect, actual, imagePath string) error {
	if expect == "" {
		return unpinnedVersion(actual, imagePath)
	}
	if expect == actual {
		return nil
	}
	return &Error{
		Kind:      KindVersionMismatch,
		Message:   "the loaded ONNX Runtime is not the pinned version",
		Expected:  expect,
		Actual:    actual,
		ImagePath: imagePath,
	}
}

// sameImage reports whether the image the loader actually mapped is the file
// that was requested. Like assertVersion it is a pure function of measured
// strings, so the shadowing check is tested without any artifact present.
//
// An empty resolved path means the loader declined to answer, which is not
// evidence of shadowing and is tolerated. On Windows paths are compared
// case-insensitively because the filesystem is; elsewhere both sides are run
// through EvalSymlinks first, because the requested path may be a symlink and
// glibc's dli_fname may echo either form.
func sameImage(requested, resolved string) bool {
	if resolved == "" {
		return true
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(requested), filepath.Clean(resolved))
	}
	return realPath(requested) == realPath(resolved)
}

func realPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return filepath.Clean(path)
}
