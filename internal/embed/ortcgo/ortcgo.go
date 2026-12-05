// Package ortcgo runs ONNX models through ONNX Runtime's C API.
//
// ONNX Runtime is loaded dynamically at runtime from an absolute path the
// caller supplies, and is never linked at build time. A normal `go build` of
// this repository therefore acquires no ONNX Runtime dependency, this package
// compiles and vets on a machine with no runtime installed, and "the library
// is missing" is an ordinary typed error rather than a failure to start.
//
// The same choice is what makes library shadowing structurally impossible
// instead of defensively handled: there is no search path to shadow, because
// there is no search. An empty Options.LibraryPath is an error, never a
// fallback to the loader's order — this project's own development machine has
// a system-wide ONNX Runtime 1.17.1 that shadowed the pinned 1.20.1 once
// already, and a silently shadowed runtime yields plausible but
// unreproducible numbers. For the same reason Options.ExpectVersion is
// mandatory: an unpinned runtime is refused, not measured and accepted.
//
// The trust boundary, stated plainly so no reader infers a defence that is not
// here: LibraryPath is a TRUSTED, operator-supplied input. What this package
// defends against is loading the WRONG LEGITIMATE ONNX Runtime — the shadowing
// case — through the absolute path, the absent search, and the runtime version
// plus resolved-image assertion. It does NOT defend against a hostile library
// at that path: the image is mapped, and its initialisers (DllMain, DT_INIT)
// run, before any assertion this package makes can execute. Verifying that an
// artifact is the file it claims to be belongs to the layer that acquires it —
// internal/embed/embedtest today, the pinned manifest under ADR-014 — and a
// caller that takes LibraryPath from an untrusted source has already lost the
// process regardless of what this package checks afterwards.
//
// The surface is deliberately narrow: RunInt64 feeds int64 tensors and reads
// float32 tensors, which is the whole of what a transformer encoder export
// needs. Tokenization, pooling, normalization and model identity belong to the
// adapter layer above, not here.
//
// Two settings move float reduction order and are therefore part of what a
// reproducible result depends on: the intra- and inter-op thread counts, which
// default to 1 and are reported by Session.Threads, and the graph optimisation
// level, which is fixed at ORT_ENABLE_ALL and is reported by
// Session.GraphOptimization. Both are measured rather than assumed so a
// caller's preparation fingerprint can record what actually ran.
//
// No value this package exports contains a native pointer, and no C memory
// outlives the call that allocated it.
package ortcgo

/*
#cgo CFLAGS: -I${SRCDIR}/include

#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unsafe"
)

// vendoredHeaderSHA256 pins include/onnxruntime_c_api.h: ONNX Runtime 1.20.1,
// MIT licensed, source and not a binary, so vendoring it costs nothing at
// build time and keeps the ABI this package compiles against pinned. The file
// is byte-identical to the header in the official onnxruntime-linux-x64-1.20.1
// archive; the win-x64 archive ships the same bytes with CRLF line endings
// (sha256 b0176725a7cc6d44c9de973330422433684ae3144e6b300ec2df755a2e6bcf64).
// The digest is taken over the LF-normalised bytes, so it pins the header's
// content and not which checkout produced it: .gitattributes marks *.h as text
// eol=lf, but core.autocrlf=true still materialises CRLF in a working tree.
// bridge.c additionally _Static_asserts ORT_API_VERSION == 20.
const vendoredHeaderSHA256 = "573a117ae6b83ead7f53da6cedaa0d7b7d9cdb45c0ba4726bac9081e67696a82"

// maxDims bounds tensor rank. ORT reports rank before shape, so a bound keeps
// the shape buffers on the stack; encoder exports are rank 2 and 3.
const maxDims = 8

// maxElements bounds how many elements any one tensor may have, on the way in
// and on the way out. 2^31 elements is 16 GiB of int64 or 8 GiB of float32:
// far past any encoder batch, and small enough that the element count times
// the element size cannot overflow. Without it a shape whose product wraps
// describes a buffer that is not there, and a model-declared output count is
// an unbounded Go allocation, which fails fatally rather than as an error.
const maxElements = 1 << 31

// maxIOCount bounds how many inputs and outputs a model may declare. Encoder
// exports declare a handful; the bound exists so a malformed model cannot ask
// for an arbitrary allocation before anything has been validated.
const maxIOCount = 256

// maxThreads bounds the pinned thread counts. The low side matters because
// ONNX Runtime reads a non-positive count as "use the machine default", so an
// unclamped value silently un-pins the reproducibility invariant; the high
// side keeps the clamp total, including values that would truncate negative in
// a C int.
const maxThreads = 1024

// maxModelArtifactBytes is a hard ceiling on one model file copied into the
// private session snapshot. It makes an accidentally selected special file or
// a concurrently growing file fail closed instead of turning Open into an
// unbounded read. Production adapters additionally pin their exact sizes.
const maxModelArtifactBytes int64 = 8 << 30

// maxModelArtifacts bounds the number of sibling files copied for one ONNX
// model. ONNX external data is intentionally explicit: an undeclared sibling
// never crosses the snapshot boundary.
const maxModelArtifacts = 32

// graphOptimization is the optimisation level every session is created with.
// Graph fusion moves float reduction order exactly as the thread counts do, so
// it is named here and reported by Session.GraphOptimization rather than being
// an undeclared knob buried in bridge.c.
const graphOptimization = "ORT_ENABLE_ALL"

// GraphOptimizationLevel is the level every valid Session reports, exported so
// a caller can name the identity a session would produce without opening one.
const GraphOptimizationLevel = graphOptimization

// DType is the element type of a model input or output.
type DType int

const (
	DTypeUnknown DType = iota
	DTypeFloat32
	DTypeInt32
	DTypeInt64
)

func (d DType) String() string {
	switch d {
	case DTypeFloat32:
		return "float32"
	case DTypeInt32:
		return "int32"
	case DTypeInt64:
		return "int64"
	default:
		return "unknown"
	}
}

func dtypeOf(elem C.int) DType {
	switch elem {
	case C.Q_ELEM_FLOAT32:
		return DTypeFloat32
	case C.Q_ELEM_INT32:
		return DTypeInt32
	case C.Q_ELEM_INT64:
		return DTypeInt64
	default:
		return DTypeUnknown
	}
}

// TensorSpec describes one model input or output as the loaded model declares
// it. Dynamic dimensions are negative; Shape's length is the rank.
type TensorSpec struct {
	Name  string
	DType DType
	Shape []int64
}

// Rank is the number of dimensions the model declares for this tensor.
func (t TensorSpec) Rank() int { return len(t.Shape) }

// Int64Tensor is a dense int64 input tensor in row-major order.
type Int64Tensor struct {
	Shape []int64
	Data  []int64
}

// FloatTensor is a dense float32 output tensor in row-major order, copied out
// of ONNX Runtime's memory.
type FloatTensor struct {
	Shape []int64
	Data  []float32
}

// Options configures one session.
type Options struct {
	// LibraryPath is the absolute path of the ONNX Runtime shared library.
	// Required: there is no default and no search.
	LibraryPath string
	// ExpectVersion must equal the version the loaded library reports, or
	// Open fails with KindVersionMismatch. It is required: an empty
	// ExpectVersion is refused exactly as an empty LibraryPath is, because
	// this package is required to assert the loaded version rather than
	// merely report it, and an unpinned runtime produces plausible,
	// unreproducible numbers. The measured version is also reported by
	// Session.RuntimeVersion.
	ExpectVersion string
	// IntraOpThreads and InterOpThreads default to 1. Thread count changes
	// float reduction order and can move the last ULP, so a reproducible
	// reindex depends on them being pinned rather than inherited from the
	// machine's core count.
	IntraOpThreads int
	InterOpThreads int
	// ModelArtifacts names every file ONNX Runtime may read for this session.
	// Open copies them into a private immutable snapshot before CreateSession.
	// The primary graph must be included when this is non-empty. SHA256 and
	// Size are an all-or-nothing pin: a model-specific caller must provide
	// both, so the byte count is checked before the file is read.
	//
	// An empty list snapshots modelPath alone without an identity pin. That is
	// suitable for generic callers, but model-specific adapters can require
	// pinned identities through Session.ModelArtifacts.
	ModelArtifacts []ModelArtifact
}

// ModelArtifact is one source file copied into a private ONNX Runtime model
// snapshot. Path's basename is preserved because ONNX external-data references
// sibling files by name. A non-empty SHA256 requires a positive Size and vice
// versa.
type ModelArtifact struct {
	Path   string
	SHA256 string
	Size   int64
}

// ArtifactIdentity records a file actually copied into the snapshot used by
// ONNX Runtime. Pinned is true only when Open verified an explicit SHA-256 and
// exact source-size pin before opening the native session.
type ArtifactIdentity struct {
	Name   string
	SHA256 string
	Size   int64
	Pinned bool
}

func threads(n int) int {
	if n < 1 {
		return 1
	}
	if n > maxThreads {
		return maxThreads
	}
	return n
}

// session holds the native state. It is unexported, and Session is a thin
// handle over it, so no exported type of this package has a field that could
// hold a native pointer.
type session struct {
	mu     sync.RWMutex
	closed bool

	api    unsafe.Pointer
	handle unsafe.Pointer
	// alloc is ORT's default allocator: process-owned, never released.
	alloc unsafe.Pointer

	version     string
	imagePath   string
	modelPath   string
	modelSHA256 string
	artifacts   []ArtifactIdentity
	snapshotDir string
	intraOp     int
	interOp     int
	inputs      []TensorSpec
	outputs     []TensorSpec
}

// Session is an open inference session. Create it with Open and release it
// with Close; it is safe for concurrent use.
type Session struct{ impl *session }

// status converts an OrtStatus into a Go error and releases it. It is called
// on every path, including the successful one, because ORT owns nothing after
// it hands the status over.
func status(api, st unsafe.Pointer, kind, what string) error {
	if st == nil {
		return nil
	}
	// The message comes out of ONNX Runtime and can quote a model-declared
	// name, so it is rendered quoted rather than pasted into the message raw.
	msg := C.GoString(C.q_status_message(api, st))
	C.q_status_release(api, st)
	return &Error{Kind: kind, Message: fmt.Sprintf("%s: %q", what, msg)}
}

// binding is one loaded ONNX Runtime image. Bindings are cached by requested
// path so a library is loaded at most once per process: the API table and the
// environment built from it are process-lived, so unloading is never correct
// once a bind has succeeded.
type binding struct {
	api       unsafe.Pointer
	version   string
	imagePath string
}

var (
	bindMu   sync.Mutex
	bindings = map[string]*binding{}
)

// checkLibraryPath rejects the two shapes of path that would reintroduce a
// search. Open calls it before anything is loaded, and bindLibrary calls it
// again because it is the load boundary and has to hold on its own.
func checkLibraryPath(path string) error {
	if path == "" {
		return &Error{
			Kind:    KindLibraryNotFound,
			Message: "LibraryPath is empty: the ONNX Runtime library must be named explicitly; there is no search-path fallback",
		}
	}
	if !filepath.IsAbs(path) {
		return &Error{
			Kind:    KindLibraryNotFound,
			Path:    path,
			Message: "LibraryPath must be absolute so the loader never searches",
		}
	}
	return nil
}

func bindLibrary(path string) (*binding, error) {
	if err := checkLibraryPath(path); err != nil {
		return nil, err
	}

	bindMu.Lock()
	defer bindMu.Unlock()
	if b, ok := bindings[path]; ok {
		return b, nil
	}

	lib, err := loadLibrary(path)
	if err != nil {
		return nil, &Error{Kind: KindLibraryNotFound, Path: path, Message: err.Error(), wrapped: err}
	}
	sym, err := lib.symbol("OrtGetApiBase")
	if err != nil {
		lib.close()
		return nil, &Error{Kind: KindLibraryNotFound, Path: path, Message: err.Error(), wrapped: err}
	}

	var api unsafe.Pointer
	var cversion *C.char
	rc := C.q_bind(sym, &api, &cversion)
	// Both strings are read out of the library before any unload below.
	version := ""
	if cversion != nil {
		version = C.GoString(cversion)
	}
	image := lib.imagePath(sym)

	switch rc {
	case 1:
		lib.close()
		return nil, &Error{
			Kind: KindLibraryNotFound, Path: path, ImagePath: image,
			Message: "OrtGetApiBase returned no API base",
		}
	case 2:
		// GetApi(ORT_API_VERSION) refusing is exactly the shadowing failure:
		// something older than the pinned header answered the call.
		lib.close()
		return nil, &Error{
			Kind: KindVersionMismatch, Path: path, ImagePath: image,
			Expected: "1.20.x", Actual: version,
			Message: "the loaded library does not implement ORT_API_VERSION 20, the pinned ONNX Runtime API version",
		}
	}

	// The requested path is absolute, but on Windows the loader resolves an
	// already-mapped module by base name before it looks at the full path, so
	// a foreign onnxruntime.dll loaded earlier in the process can answer for
	// the pinned one. The image the loader reports is the only signal that
	// happened, which is why it is asserted and not merely reported.
	if !sameImage(path, image) {
		lib.close()
		return nil, &Error{
			Kind: KindLibraryShadowed, Path: path, ImagePath: image,
			Message: "the loader mapped a different ONNX Runtime image than the requested file: " +
				"another copy of this library is already loaded in the process and shadows the pinned one",
		}
	}

	b := &binding{api: api, version: version, imagePath: image}
	bindings[path] = b
	return b, nil
}

// One OrtEnv per process, created once and never released: env and session
// destruction ordering is a known use-after-free source, and the env is cheap
// and process-lived. Close deliberately does not touch it.
var (
	envMu  sync.Mutex
	envPtr unsafe.Pointer
	envAPI unsafe.Pointer
)

func processEnv(api unsafe.Pointer) (unsafe.Pointer, error) {
	envMu.Lock()
	defer envMu.Unlock()
	if envPtr == nil {
		// Only success latches. Caching the failure would let one transient
		// fault poison every later Open in the process, and a failed load is
		// required to leave no global state behind.
		var ptr unsafe.Pointer
		if err := status(api, C.q_create_env(api, &ptr), KindEnvFailed, "CreateEnv"); err != nil {
			return nil, err
		}
		envPtr, envAPI = ptr, api
	}
	if envAPI != api {
		// A second, different ONNX Runtime image in one process: the env
		// belongs to the first library and using it with another one's
		// sessions is undefined. Refuse instead of guessing.
		return nil, &Error{
			Kind:      KindLibraryConflict,
			Message:   "a different ONNX Runtime library is already bound in this process",
			ImagePath: envImagePath(),
		}
	}
	return envPtr, nil
}

func envImagePath() string {
	bindMu.Lock()
	defer bindMu.Unlock()
	for _, b := range bindings {
		if b.api == envAPI {
			return b.imagePath
		}
	}
	return ""
}

// Open loads the model at modelPath through the ONNX Runtime library named by
// opts.LibraryPath. It verifies the runtime's version and records which image
// was actually mapped, then reads the model's input and output contract; a
// model this package cannot run is rejected here, before any inference.
func Open(modelPath string, opts Options) (*Session, error) {
	// Both requirements are checked before any image is mapped, and the path
	// first: an empty LibraryPath is library_not_found, and an unpinned
	// runtime is refused without loading anything at all.
	if err := checkLibraryPath(opts.LibraryPath); err != nil {
		return nil, err
	}
	if err := requireVersionPin(opts.ExpectVersion); err != nil {
		return nil, err
	}
	b, err := bindLibrary(opts.LibraryPath)
	if err != nil {
		return nil, err
	}
	if err = assertVersion(opts.ExpectVersion, b.version, b.imagePath); err != nil {
		return nil, err
	}
	snapshot, err := snapshotModelArtifacts(modelPath, opts.ModelArtifacts)
	if err != nil {
		return nil, err
	}
	keepSnapshot := false
	defer func() {
		if !keepSnapshot {
			_ = os.RemoveAll(snapshot.dir)
		}
	}()

	env, err := processEnv(b.api)
	if err != nil {
		return nil, err
	}
	var alloc unsafe.Pointer
	if err = status(b.api, C.q_default_allocator(b.api, &alloc), KindEnvFailed, "GetAllocatorWithDefaultOptions"); err != nil {
		return nil, err
	}

	cmodel := C.CString(snapshot.modelPath)
	defer C.free(unsafe.Pointer(cmodel))
	intraOp, interOp := threads(opts.IntraOpThreads), threads(opts.InterOpThreads)
	var handle unsafe.Pointer
	err = status(b.api,
		C.q_create_session(b.api, env, cmodel, C.int(intraOp), C.int(interOp), &handle),
		KindModelInvalid, "CreateSession")
	if err != nil {
		return nil, err
	}
	sessionsCreated.Add(1)

	s := &session{
		api: b.api, handle: handle, alloc: alloc,
		version: b.version, imagePath: b.imagePath,
		modelPath: snapshot.modelPath, modelSHA256: snapshot.modelSHA256,
		artifacts: snapshot.artifacts, snapshotDir: snapshot.dir,
		intraOp: intraOp, interOp: interOp,
	}
	if err = s.introspect(); err != nil {
		// A failed Open leaves nothing behind: the session is released here,
		// and the only global state touched is the env, which is meant to
		// outlive every session. A later Open must succeed.
		s.release()
		return nil, err
	}
	if err = s.checkContract(); err != nil {
		s.release()
		return nil, err
	}
	keepSnapshot = true
	return &Session{impl: s}, nil
}

func (s *session) release() {
	C.q_release_session(s.api, s.handle)
	sessionsReleased.Add(1)
	s.handle = nil
}

// introspect reads the model's declared inputs and outputs. Every name ORT
// allocates is copied into a Go string and freed with ORT's own allocator
// before returning, so no C string outlives Open.
func (s *session) introspect() error {
	var nIn, nOut C.size_t
	if err := status(s.api, C.q_io_counts(s.api, s.handle, &nIn, &nOut), KindContractMismatch, "session input/output count"); err != nil {
		return err
	}
	if uint64(nIn) > maxIOCount || uint64(nOut) > maxIOCount {
		return &Error{Kind: KindContractMismatch,
			Message: fmt.Sprintf("model declares %d inputs and %d outputs, more than the supported maximum of %d",
				uint64(nIn), uint64(nOut), maxIOCount)}
	}
	var err error
	if s.inputs, err = s.specs(int(nIn), false); err != nil {
		return err
	}
	s.outputs, err = s.specs(int(nOut), true)
	return err
}

func (s *session) specs(n int, output bool) ([]TensorSpec, error) {
	what := "input"
	isOutput := C.int(0)
	if output {
		what = "output"
		isOutput = 1
	}
	specs := make([]TensorSpec, 0, n)
	for i := 0; i < n; i++ {
		var cname *C.char
		if err := status(s.api, C.q_io_name(s.api, s.handle, s.alloc, C.size_t(i), isOutput, &cname),
			KindContractMismatch, fmt.Sprintf("%s name %d", what, i)); err != nil {
			return nil, err
		}
		namesCreated.Add(1)
		name := C.GoString(cname)
		// Freed before the status is examined: returning early on a failed
		// free would leak the buffer and leave the counter unbalanced, which
		// is the whole point of counting it. A refused free still counts as
		// released — the buffer is not knowably still there — but it also
		// increments its own counter, so the failure cannot hide inside a
		// balance that looks correct.
		freeErr := status(s.api, C.q_free_name(s.api, s.alloc, unsafe.Pointer(cname)),
			KindEnvFailed, "AllocatorFree")
		namesReleased.Add(1)
		if freeErr != nil {
			namesFreeFailed.Add(1)
			return nil, freeErr
		}

		var elem C.int
		var ndim C.size_t
		dims := make([]C.int64_t, maxDims)
		if err := status(s.api, C.q_io_type(s.api, s.handle, C.size_t(i), isOutput, &elem, &ndim, &dims[0], maxDims),
			KindContractMismatch, fmt.Sprintf("%s type %d (%q)", what, i, name)); err != nil {
			return nil, err
		}
		shape := make([]int64, int(ndim))
		for d := range shape {
			shape[d] = int64(dims[d])
		}
		specs = append(specs, TensorSpec{Name: name, DType: dtypeOf(elem), Shape: shape})
	}
	return specs, nil
}

// checkContract rejects, at Open, every model this package could not run:
// RunInt64 can only feed int64 and can only read float32. Catching it here
// means a contract mismatch never reaches an inference.
func (s *session) checkContract() error {
	if len(s.inputs) == 0 || len(s.outputs) == 0 {
		return &Error{Kind: KindContractMismatch, Message: "model declares no inputs or no outputs"}
	}
	if err := rejectDuplicateNames(s.inputs, "input"); err != nil {
		return err
	}
	if err := rejectDuplicateNames(s.outputs, "output"); err != nil {
		return err
	}
	for _, in := range s.inputs {
		if in.DType != DTypeInt64 {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("input %q is %s, but this provider only feeds int64 tensors", in.Name, in.DType)}
		}
		if in.Rank() == 0 {
			return &Error{Kind: KindContractMismatch, Message: fmt.Sprintf("input %q is a scalar", in.Name)}
		}
	}
	for _, out := range s.outputs {
		if out.DType != DTypeFloat32 {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("output %q is %s, but this provider only reads float32 tensors", out.Name, out.DType)}
		}
	}
	return nil
}

// rejectDuplicateNames refuses a model that declares one name twice. Names are
// the keys this package feeds and returns tensors by, so two identically named
// outputs would collapse into a single map entry and hand the caller fewer
// tensors than the model declares, with nothing to read as an error.
func rejectDuplicateNames(specs []TensorSpec, what string) error {
	seen := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		if _, dup := seen[spec.Name]; dup {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("model declares %s %q more than once, and this provider keys tensors by name", what, spec.Name)}
		}
		seen[spec.Name] = struct{}{}
	}
	return nil
}

// valid reports whether this handle was produced by Open. A zero Session is a
// legal Go value that reaches every method below, and none of them may
// dereference their way into a nil pointer panic on it.
func (s *Session) valid() bool { return s != nil && s.impl != nil }

// Inputs reports the model's declared inputs, in model order.
func (s *Session) Inputs() []TensorSpec {
	if !s.valid() {
		return nil
	}
	return cloneSpecs(s.impl.inputs)
}

// Outputs reports the model's declared outputs, in model order.
func (s *Session) Outputs() []TensorSpec {
	if !s.valid() {
		return nil
	}
	return cloneSpecs(s.impl.outputs)
}

// RuntimeVersion is the version string the loaded library reported, measured
// at load time rather than assumed from the path.
func (s *Session) RuntimeVersion() string {
	if !s.valid() {
		return ""
	}
	return s.impl.version
}

// LibraryPath is the path of the image the loader says it mapped: on Windows
// GetModuleFileNameW's full path for the module, and on unix the name the
// dynamic linker recorded for the object that provided OrtGetApiBase, which is
// the requested path itself unless another copy of the library was already
// loaded. It is measured for exactly that case; it is not a realpath.
func (s *Session) LibraryPath() string {
	if !s.valid() {
		return ""
	}
	return s.impl.imagePath
}

// ModelPath is the private snapshot file opened as this session's ONNX graph.
// It is not the mutable caller-supplied source path.
func (s *Session) ModelPath() string {
	if !s.valid() {
		return ""
	}
	return s.impl.modelPath
}

// ModelSHA256 is the SHA-256 of the graph snapshot that ONNX Runtime opened.
func (s *Session) ModelSHA256() string {
	if !s.valid() {
		return ""
	}
	return s.impl.modelSHA256
}

// ModelArtifacts reports identities of every private snapshot file that ONNX
// Runtime may read for this session. The returned slice is independent of the
// session, so callers cannot mutate its recorded identity.
func (s *Session) ModelArtifacts() []ArtifactIdentity {
	if !s.valid() {
		return nil
	}
	return slices.Clone(s.impl.artifacts)
}

// Threads reports the intra- and inter-op thread counts this session was
// actually created with, after clamping. They default to 1 and belong in any
// fingerprint that claims a result is reproducible, because thread count
// changes float reduction order.
func (s *Session) Threads() (intra, inter int) {
	if !s.valid() {
		return 0, 0
	}
	return s.impl.intraOp, s.impl.interOp
}

// GraphOptimization reports the ONNX Runtime graph optimisation level every
// session is created with. It is fixed, and it is reported because graph
// fusion moves float reduction order just as the thread counts do.
func (s *Session) GraphOptimization() string {
	if !s.valid() {
		return ""
	}
	return graphOptimization
}

func cloneSpecs(in []TensorSpec) []TensorSpec {
	out := make([]TensorSpec, len(in))
	for i, spec := range in {
		spec.Shape = slices.Clone(spec.Shape)
		out[i] = spec
	}
	return out
}

type modelSnapshot struct {
	dir         string
	modelPath   string
	modelSHA256 string
	artifacts   []ArtifactIdentity
}

// snapshotModelArtifacts copies the exact regular files that a session may
// open into a new, mode-0700 directory. ONNX Runtime receives only the copied
// graph, so replacing a graph or external-data sibling after verification
// cannot alter what native code reads. The caller removes snapshot.dir after a
// failed Open; Close removes it after releasing a successful session.
func snapshotModelArtifacts(modelPath string, supplied []ModelArtifact) (modelSnapshot, error) {
	artifacts, graphIndex, err := normalizeModelArtifacts(modelPath, supplied)
	if err != nil {
		return modelSnapshot{}, err
	}
	dir, err := os.MkdirTemp("", "quipu3-ort-model-")
	if err != nil {
		return modelSnapshot{}, &Error{Kind: KindSnapshotUnavailable, Path: modelPath, Message: fmt.Sprintf("create model snapshot: %v", err), wrapped: err}
	}
	snapshot := modelSnapshot{dir: dir, artifacts: make([]ArtifactIdentity, 0, len(artifacts))}
	failed := true
	defer func() {
		if failed {
			_ = os.RemoveAll(dir)
		}
	}()
	for index, artifact := range artifacts {
		name := filepath.Base(artifact.Path)
		destination := filepath.Join(dir, name)
		identity, err := copyModelArtifact(artifact, destination)
		if err != nil {
			return modelSnapshot{}, err
		}
		snapshot.artifacts = append(snapshot.artifacts, identity)
		if index == graphIndex {
			snapshot.modelPath = destination
			snapshot.modelSHA256 = identity.SHA256
		}
	}
	failed = false
	return snapshot, nil
}

func normalizeModelArtifacts(modelPath string, supplied []ModelArtifact) ([]ModelArtifact, int, error) {
	if modelPath == "" {
		return nil, 0, &Error{Kind: KindModelNotFound, Message: "model path is empty"}
	}
	artifacts := supplied
	if len(artifacts) == 0 {
		artifacts = []ModelArtifact{{Path: modelPath}}
	}
	if len(artifacts) > maxModelArtifacts {
		return nil, 0, &Error{Kind: KindModelInvalid, Path: modelPath, Message: fmt.Sprintf("model declares %d snapshot artifacts, more than the maximum of %d", len(artifacts), maxModelArtifacts)}
	}
	modelClean, err := filepath.Abs(modelPath)
	if err != nil {
		return nil, 0, &Error{Kind: KindModelNotFound, Path: modelPath, Message: err.Error(), wrapped: err}
	}
	seenNames := make(map[string]struct{}, len(artifacts))
	graphIndex := -1
	for index, artifact := range artifacts {
		if artifact.Path == "" {
			return nil, 0, &Error{Kind: KindModelInvalid, Path: modelPath, Message: fmt.Sprintf("model artifact %d has an empty path", index)}
		}
		if (artifact.SHA256 == "") != (artifact.Size == 0) || artifact.Size < 0 {
			return nil, 0, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact SHA-256 and positive size must be pinned together"}
		}
		if artifact.SHA256 != "" && !isLowerSHA256(artifact.SHA256) {
			return nil, 0, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact SHA-256 must be 64 lower-case hexadecimal characters"}
		}
		name := filepath.Base(artifact.Path)
		if name == "." || name == string(filepath.Separator) {
			return nil, 0, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact path must name a file"}
		}
		if _, exists := seenNames[name]; exists {
			return nil, 0, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: fmt.Sprintf("duplicate model artifact basename %q", name)}
		}
		seenNames[name] = struct{}{}
		artifactClean, err := filepath.Abs(artifact.Path)
		if err != nil {
			return nil, 0, &Error{Kind: KindModelNotFound, Path: artifact.Path, Message: err.Error(), wrapped: err}
		}
		if artifactClean == modelClean {
			if graphIndex >= 0 {
				return nil, 0, &Error{Kind: KindModelInvalid, Path: modelPath, Message: "model graph is listed more than once"}
			}
			graphIndex = index
		}
	}
	if graphIndex < 0 {
		return nil, 0, &Error{Kind: KindModelInvalid, Path: modelPath, Message: "ModelArtifacts must include modelPath"}
	}
	return artifacts, graphIndex, nil
}

func copyModelArtifact(artifact ModelArtifact, destination string) (ArtifactIdentity, error) {
	info, err := os.Lstat(artifact.Path)
	if err != nil {
		return ArtifactIdentity{}, &Error{Kind: KindModelNotFound, Path: artifact.Path, Message: err.Error(), wrapped: err}
	}
	if !info.Mode().IsRegular() {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact must be a regular file"}
	}
	if info.Size() > maxModelArtifactBytes {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: fmt.Sprintf("model artifact size %d exceeds the maximum of %d bytes", info.Size(), maxModelArtifactBytes)}
	}
	if artifact.Size > 0 && info.Size() != artifact.Size {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: fmt.Sprintf("model artifact size %d, want pinned %d", info.Size(), artifact.Size)}
	}
	source, err := os.Open(artifact.Path)
	if err != nil {
		return ArtifactIdentity{}, &Error{Kind: KindModelNotFound, Path: artifact.Path, Message: err.Error(), wrapped: err}
	}
	defer source.Close()
	opened, err := source.Stat()
	if err != nil {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: err.Error(), wrapped: err}
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact changed before it could be opened"}
	}
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ArtifactIdentity{}, &Error{Kind: KindSnapshotUnavailable, Path: destination, Message: err.Error(), wrapped: err}
	}
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(output, h), io.LimitReader(source, maxModelArtifactBytes+1))
	closeErr := output.Close()
	if copyErr != nil {
		var pathError *os.PathError
		if errors.Is(copyErr, io.ErrShortWrite) || errors.As(copyErr, &pathError) && pathError.Path == destination {
			return ArtifactIdentity{}, &Error{Kind: KindSnapshotUnavailable, Path: destination, Message: copyErr.Error(), wrapped: copyErr}
		}
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: copyErr.Error(), wrapped: copyErr}
	}
	if closeErr != nil {
		return ArtifactIdentity{}, &Error{Kind: KindSnapshotUnavailable, Path: destination, Message: closeErr.Error(), wrapped: closeErr}
	}
	if written > maxModelArtifactBytes {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: fmt.Sprintf("model artifact grew beyond the maximum of %d bytes while copied", maxModelArtifactBytes)}
	}
	if artifact.Size > 0 && written != artifact.Size {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: fmt.Sprintf("model artifact changed while copied: %d bytes, want pinned %d", written, artifact.Size)}
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if artifact.SHA256 != "" && digest != artifact.SHA256 {
		return ArtifactIdentity{}, &Error{Kind: KindModelInvalid, Path: artifact.Path, Message: "model artifact SHA-256 does not match pinned value"}
	}
	return ArtifactIdentity{Name: filepath.Base(artifact.Path), SHA256: digest, Size: written, Pinned: artifact.SHA256 != ""}, nil
}

func isLowerSHA256(value string) bool {
	if len(value) != 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// RunInt64 runs one inference. Every declared input must be supplied exactly
// once, keyed by model input name; the result holds one tensor per model
// output, copied into Go memory.
//
// Cancelling ctx asks ONNX Runtime to terminate the run; the call then returns
// KindRunCanceled, with Error.Before reporting whether the context had already
// ended before the run started. If the run finishes before the terminate flag
// lands, it returns its result normally — cancellation is best-effort and
// never aborts a completed inference. The watcher that sets the flag is joined
// before the run options are released, so cancellation can never touch freed
// native memory.
func (s *Session) RunInt64(ctx context.Context, inputs map[string]Int64Tensor) (map[string]FloatTensor, error) {
	if !s.valid() {
		return nil, &Error{Kind: KindSessionClosed, Message: "session was never opened"}
	}
	return s.impl.run(ctx, inputs)
}

func (s *session) run(ctx context.Context, inputs map[string]Int64Tensor) (map[string]FloatTensor, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Run holds the read lock and Close the write lock: concurrent runs
	// proceed together, and a Close blocks until the runs in flight finish
	// instead of freeing the session underneath them.
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, &Error{Kind: KindSessionClosed, Message: "session is closed"}
	}
	if err := ctx.Err(); err != nil {
		return nil, &Error{Kind: KindRunCanceled, Before: true, Message: "context ended before the run started", wrapped: err}
	}
	if err := s.checkInputs(inputs); err != nil {
		return nil, err
	}

	nIn, nOut := len(s.inputs), len(s.outputs)
	// All four arrays are allocated before the unwind below is installed, so
	// that unwind never has to reason about a partly allocated call.
	arrays := [4]unsafe.Pointer{}
	for i, n := range [4]int{nIn, nIn, nOut, nOut} {
		p, err := newPtrArray(n)
		if err != nil {
			for _, q := range arrays[:i] {
				C.free(q)
			}
			return nil, err
		}
		arrays[i] = p
	}
	inNames, inValues, outNames, outValues := arrays[0], arrays[1], arrays[2], arrays[3]
	nameSlice := func(p unsafe.Pointer, n int) []*C.char { return unsafe.Slice((**C.char)(p), n) }
	valueSlice := func(p unsafe.Pointer, n int) []unsafe.Pointer { return unsafe.Slice((*unsafe.Pointer)(p), n) }
	var buffers []unsafe.Pointer

	// One unwind for everything native this call allocates, in the only order
	// that is safe: OrtValues first, then the buffers those values point at,
	// then the plain C arrays and strings.
	defer func() {
		for _, v := range valueSlice(inValues, nIn) {
			if v != nil {
				C.q_release_value(s.api, v)
				valuesReleased.Add(1)
			}
		}
		for _, v := range valueSlice(outValues, nOut) {
			if v != nil {
				C.q_release_value(s.api, v)
				valuesReleased.Add(1)
			}
		}
		for _, b := range buffers {
			C.free(b)
		}
		for _, n := range nameSlice(inNames, nIn) {
			C.free(unsafe.Pointer(n))
		}
		for _, n := range nameSlice(outNames, nOut) {
			C.free(unsafe.Pointer(n))
		}
		C.free(inNames)
		C.free(inValues)
		C.free(outNames)
		C.free(outValues)
	}()

	for i, spec := range s.inputs {
		t := inputs[spec.Name]
		// ONNX Runtime keeps this pointer for the value's lifetime, and cgo
		// forbids C retaining a Go pointer: the data is copied into C memory
		// and freed only after ReleaseValue, above. Getting this wrong crashes
		// only under GC pressure — rarely, and in production.
		data, nbytes, err := cInt64s(t.Data)
		if err != nil {
			return nil, err
		}
		buffers = append(buffers, data)
		shape, _, err := cInt64s(t.Shape)
		if err != nil {
			return nil, err
		}
		buffers = append(buffers, shape)

		nameSlice(inNames, nIn)[i] = C.CString(spec.Name)
		var value unsafe.Pointer
		if err := status(s.api,
			C.q_create_int64_tensor(s.api, data, nbytes, (*C.int64_t)(shape), C.size_t(len(t.Shape)), &value),
			KindRunFailed, fmt.Sprintf("CreateTensorWithDataAsOrtValue for input %q", spec.Name)); err != nil {
			return nil, err
		}
		valuesCreated.Add(1)
		valueSlice(inValues, nIn)[i] = value
	}
	for i, spec := range s.outputs {
		nameSlice(outNames, nOut)[i] = C.CString(spec.Name)
	}

	var runOptions unsafe.Pointer
	if err := status(s.api, C.q_create_run_options(s.api, &runOptions), KindRunFailed, "CreateRunOptions"); err != nil {
		return nil, err
	}
	runOptionsCreated.Add(1)

	watchDone := make(chan struct{})
	var watcher sync.WaitGroup
	if ctx.Done() != nil {
		watcher.Add(1)
		go func() {
			defer watcher.Done()
			select {
			case <-ctx.Done():
				// Best effort: ORT may already have finished, in which case
				// the flag is set on options nobody will read again.
				_ = status(s.api, C.q_run_terminate(s.api, runOptions), KindRunFailed, "RunOptionsSetTerminate")
			case <-watchDone:
			}
		}()
	}

	runErr := status(s.api,
		C.q_run(s.api, s.handle, runOptions,
			(**C.char)(inNames), (*unsafe.Pointer)(inValues), C.size_t(nIn),
			(**C.char)(outNames), C.size_t(nOut), (*unsafe.Pointer)(outValues)),
		KindRunFailed, "Run")

	// ORT may have populated some outputs even on a failed Run, and the
	// deferred unwind releases every non-nil output unconditionally. Counting
	// them here, before the error is examined, is what keeps created ==
	// released on the failing path too; counting them only on success would
	// make a failed run look like a negative leak.
	produced := valueSlice(outValues, nOut)
	for _, v := range produced {
		if v != nil {
			valuesCreated.Add(1)
		}
	}

	// The watcher touches runOptions, so it is joined before the options are
	// released; a fire-and-forget watcher would be a use-after-free of its own.
	close(watchDone)
	watcher.Wait()
	C.q_release_run_options(s.api, runOptions)
	runOptionsReleased.Add(1)

	if runErr != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, &Error{Kind: KindRunCanceled, Message: "the run was terminated by context cancellation", wrapped: cerr}
		}
		return nil, runErr
	}

	// The output values ORT allocated are already counted above; the deferred
	// unwind releases them after they have been copied into Go memory.
	out := make(map[string]FloatTensor, nOut)
	for i, spec := range s.outputs {
		if produced[i] == nil {
			return nil, &Error{Kind: KindRunFailed, Message: fmt.Sprintf("output %q was not produced", spec.Name)}
		}
		t, err := s.readFloatTensor(produced[i], spec.Name)
		if err != nil {
			return nil, err
		}
		out[spec.Name] = t
	}
	return out, nil
}

// readFloatTensor copies one output out of ORT's memory. The pointer it reads
// belongs to the OrtValue and is never kept past this function.
func (s *session) readFloatTensor(value unsafe.Pointer, name string) (FloatTensor, error) {
	var elem C.int
	var ndim, count C.size_t
	var data unsafe.Pointer
	dims := make([]C.int64_t, maxDims)
	if err := status(s.api, C.q_value_float(s.api, value, &elem, &ndim, &dims[0], maxDims, &count, &data),
		KindRunFailed, fmt.Sprintf("reading output %q", name)); err != nil {
		return FloatTensor{}, err
	}
	// The count is the model's claim about ORT's buffer, not this package's.
	// Bounding it keeps an implausible claim a typed error instead of an
	// unrecoverable Go allocation failure, and keeps the int conversion below
	// exact on a 32-bit build — which is why the bound excludes maxElements
	// itself: 1<<31 is the first count int(count) could not carry there.
	if uint64(count) >= maxElements {
		return FloatTensor{}, &Error{Kind: KindContractMismatch,
			Message: fmt.Sprintf("output %q declares %d elements, which the supported maximum of %d excludes", name, uint64(count), maxElements)}
	}
	if dtypeOf(elem) != DTypeFloat32 {
		return FloatTensor{}, &Error{Kind: KindContractMismatch,
			Message: fmt.Sprintf("output %q produced %s, not float32", name, dtypeOf(elem))}
	}
	shape := make([]int64, int(ndim))
	for d := range shape {
		shape[d] = int64(dims[d])
	}
	// A claimed element count with no buffer behind it is ONNX Runtime breaking
	// its own contract. It is a typed error rather than a panic inside
	// unsafe.Slice, which would take the caller's process down instead of
	// failing one run.
	if count > 0 && data == nil {
		return FloatTensor{}, &Error{Kind: KindRunFailed,
			Message: fmt.Sprintf("output %q declares %d elements but ONNX Runtime returned no data pointer", name, uint64(count))}
	}
	out := FloatTensor{Shape: shape, Data: make([]float32, int(count))}
	if count > 0 {
		copy(out.Data, unsafe.Slice((*float32)(data), int(count)))
	}
	return out, nil
}

// checkInputs enforces the model's contract against what the caller supplied,
// before anything native is allocated.
func (s *session) checkInputs(inputs map[string]Int64Tensor) error {
	if len(inputs) != len(s.inputs) {
		return &Error{Kind: KindContractMismatch,
			Message: fmt.Sprintf("model needs inputs [%s], got [%s]", specNames(s.inputs), sortedKeys(inputs))}
	}
	for _, spec := range s.inputs {
		t, ok := inputs[spec.Name]
		if !ok {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("missing input %q; model needs [%s]", spec.Name, specNames(s.inputs))}
		}
		if len(t.Shape) == 0 {
			return &Error{Kind: KindContractMismatch, Message: fmt.Sprintf("input %q has no shape", spec.Name)}
		}
		if len(t.Shape) != spec.Rank() {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("input %q has rank %d, model declares rank %d", spec.Name, len(t.Shape), spec.Rank())}
		}
		want := int64(1)
		for _, d := range t.Shape {
			if d <= 0 {
				return &Error{Kind: KindContractMismatch,
					Message: fmt.Sprintf("input %q has non-positive dimension in shape %v", spec.Name, t.Shape)}
			}
			// Strictly positive dimensions still multiply to a wrapped
			// product, and a wrapped product can equal len(Data): that would
			// hand ORT a short buffer described as an enormous tensor, which
			// it reads out of bounds. The bound is checked before the multiply
			// so the multiply itself cannot overflow.
			if d > math.MaxInt64/want {
				return &Error{Kind: KindContractMismatch,
					Message: fmt.Sprintf("input %q shape %v overflows the element count", spec.Name, t.Shape)}
			}
			want *= d
			// The bound excludes maxElements itself, exactly as the output
			// side does: 1<<31 is the first count an int could not carry on a
			// 32-bit build, and the two directions have to agree or a tensor
			// this package accepts on the way in is one it cannot read back.
			if want >= maxElements {
				return &Error{Kind: KindContractMismatch,
					Message: fmt.Sprintf("input %q shape %v needs %d elements, which the supported maximum of %d excludes",
						spec.Name, t.Shape, want, maxElements)}
			}
		}
		if want != int64(len(t.Data)) {
			return &Error{Kind: KindContractMismatch,
				Message: fmt.Sprintf("input %q shape %v needs %d elements, got %d", spec.Name, t.Shape, want, len(t.Data))}
		}
	}
	return nil
}

func specNames(specs []TensorSpec) string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	return strings.Join(names, ", ")
}

func sortedKeys(m map[string]Int64Tensor) string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// Close releases the session. It is idempotent, and it blocks until the runs
// in flight have finished, so no inference can be executing on a session being
// freed. The process-wide environment is deliberately untouched.
func (s *Session) Close() error {
	if !s.valid() {
		return nil
	}
	s.impl.mu.Lock()
	defer s.impl.mu.Unlock()
	if s.impl.closed {
		return nil
	}
	s.impl.closed = true
	s.impl.release()
	if err := os.RemoveAll(s.impl.snapshotDir); err != nil {
		return &Error{Kind: KindModelInvalid, Path: s.impl.snapshotDir, Message: fmt.Sprintf("remove model snapshot: %v", err), wrapped: err}
	}
	s.impl.snapshotDir = ""
	return nil
}

// newPtrArray allocates a zeroed C array of n pointers. Zero-length arrays
// still get one slot so the pointer is valid to free. A NULL return is an
// error rather than something the unwind path discovers, where it would panic
// inside a defer.
func newPtrArray(n int) (unsafe.Pointer, error) {
	if n < 1 {
		n = 1
	}
	p := C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof(unsafe.Pointer(nil))))
	if p == nil {
		return nil, &Error{Kind: KindRunFailed, Message: "out of memory allocating a pointer array"}
	}
	return p, nil
}

// cInt64s copies int64s into C memory. Anything an OrtValue might retain has
// to live outside the Go heap; out-parameters, which ORT only writes into, do
// not and stay in Go memory.
func cInt64s(v []int64) (unsafe.Pointer, C.size_t, error) {
	nbytes := C.size_t(len(v)) * C.size_t(unsafe.Sizeof(C.int64_t(0)))
	// ORT is told that nbytes of buffer hold len(v) int64 elements, so a byte
	// count that is not exactly eight per element describes a buffer that is
	// not there. It is checked before the allocation rather than after the
	// copy: the point is to prevent a truncated allocation, not to report one.
	if uintptr(nbytes) != uintptr(len(v))*8 {
		return nil, 0, &Error{Kind: KindContractMismatch,
			Message: fmt.Sprintf("%d int64 elements do not fit a %d-byte buffer", len(v), uint64(nbytes))}
	}
	// malloc(0) may legally return NULL, which is not an allocation failure;
	// one byte is asked for instead so the NULL check below means what it says.
	request := nbytes
	if request == 0 {
		request = 1
	}
	p := C.malloc(request)
	if p == nil {
		return nil, 0, &Error{Kind: KindRunFailed, Message: "out of memory allocating a tensor buffer"}
	}
	copy(unsafe.Slice((*int64)(p), len(v)), v)
	return p, nbytes, nil
}
