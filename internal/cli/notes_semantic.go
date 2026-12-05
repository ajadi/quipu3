package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/embed/adapter/e5"
	"github.com/ajadi/quipu3/internal/embed/adapter/gte"
	"github.com/ajadi/quipu3/internal/embed/artifacts"
	"github.com/ajadi/quipu3/internal/embed/bundled"
	"github.com/ajadi/quipu3/internal/embed/ortcgo"
	"github.com/ajadi/quipu3/internal/notesemantic"
	"github.com/ajadi/quipu3/internal/store"
)

// The pinned ONNX Runtime version of the committed acquisition manifest.
const notesSemanticRuntimeVersion = "1.20.1"

func notesSemanticUnavailable() error {
	return notesemantic.StartupFailure(notesemantic.ReasonArtifactInvalid)
}

func notesSemanticFileError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return notesemantic.StartupFailure(notesemantic.ReasonArtifactMissing)
	}
	return notesSemanticUnavailable()
}

func notesSemanticProviderError(err error) error {
	switch ortcgo.KindOf(err) {
	case ortcgo.KindSnapshotUnavailable:
		return notesemantic.StartupFailure(notesemantic.ReasonSnapshotStorage)
	case ortcgo.KindModelNotFound:
		return notesSemanticFileError(err)
	case ortcgo.KindLibraryNotFound, ortcgo.KindLibraryConflict, ortcgo.KindLibraryShadowed, ortcgo.KindVersionMismatch, ortcgo.KindEnvFailed:
		return notesemantic.StartupFailure(notesemantic.ReasonRuntimeOpen)
	default:
		return notesSemanticUnavailable()
	}
}

// notesSemanticPaths resolves the files of the installed bundled model
// (bundled.Installed()) under root; see bundledModelPaths.
func notesSemanticPaths(root string) (model, tokenizer, library string, librarySize int64, librarySHA string, err error) {
	return bundledModelPaths(root, bundled.Installed())
}

// bundledModelPaths resolves profile's pinned model, tokenizer and the ONNX
// Runtime library under root, laid out exactly as the committed acquisition
// manifest installs them (root/.local/...). It returns the runtime library's
// pin; the model and tokenizer pins are enforced by the adapter itself.
func bundledModelPaths(root string, profile bundled.Profile) (model, tokenizer, library string, librarySize int64, librarySHA string, err error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", "", "", 0, "", notesSemanticUnavailable()
	}
	manifest, err := artifacts.Load()
	if err != nil {
		return "", "", "", 0, "", notesSemanticUnavailable()
	}
	selected, err := manifest.ForPlatform(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		return "", "", "", 0, "", notesSemanticUnavailable()
	}
	for _, artifact := range selected {
		switch {
		case artifact.Name == profile.ModelArtifact && artifact.SHA256 == profile.ModelSHA256 && artifact.Size == profile.ModelSize:
			model = filepath.Join(root, filepath.FromSlash(artifact.Destination))
		case artifact.Name == profile.TokenizerArtifact && artifact.SHA256 == profile.TokenizerSHA256 && artifact.Size == profile.TokenizerSize:
			tokenizer = filepath.Join(root, filepath.FromSlash(artifact.Destination))
		case artifact.Archive != nil && strings.HasPrefix(artifact.Name, "onnxruntime-") && strings.HasSuffix(artifact.Name, "-"+notesSemanticRuntimeVersion) && len(artifact.Archive.Files) == 1:
			if library != "" {
				return "", "", "", 0, "", notesSemanticUnavailable()
			}
			file := artifact.Archive.Files[0]
			library, librarySize, librarySHA = filepath.Join(root, filepath.FromSlash(file.Destination)), file.Size, file.SHA256
		}
	}
	if model == "" || tokenizer == "" || library == "" {
		return "", "", "", 0, "", notesSemanticUnavailable()
	}
	return model, tokenizer, library, librarySize, librarySHA, nil
}

// verifyNotesSemanticFile checks a regular file's exact size and SHA-256
// before any native code may load it.
func verifyNotesSemanticFile(path string, size int64, digest string) error {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() != size {
		return notesSemanticUnavailable()
	}
	f, err := os.Open(path)
	if err != nil {
		return notesSemanticUnavailable()
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return notesSemanticUnavailable()
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, size+1)); err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return notesSemanticUnavailable()
	}
	return nil
}

// openNotesSemanticModel opens the installed bundled model from explicit
// operator-selected local files. It never downloads.
func openNotesSemanticModel(root string) (notesemantic.Embedder, error) {
	return openInstalledModel(root)
}

// openInstalledModel opens the model this program bundles (bundled.Installed())
// with its exact embedding identity, which local search by meaning records as
// its generation.
func openInstalledModel(root string) (api.MeaningModel, error) {
	return openBundledModel(root, bundled.Installed())
}

// openBundledModel opens one pinned bundled profile. The runtime library is
// hashed here; the model graph is hashed by ortcgo while it is snapshotted,
// and the tokenizer by the adapter, all before inference.
func openBundledModel(root string, profile bundled.Profile) (api.MeaningModel, error) {
	switch profile.Name {
	case gte.Name:
		adapter, err := openPinnedGTE(root)
		if err != nil {
			return nil, err
		}
		return adapter, nil
	case e5.Name:
		adapter, err := openPinnedE5(root)
		if err != nil {
			return nil, err
		}
		return adapter, nil
	}
	return nil, notesSemanticUnavailable()
}

// bundledRuntime resolves profile's files and checks the ONNX Runtime library
// before it may be loaded. The library is hashed and then loaded by path, and
// the loader resolves its dependencies from the library's own directory
// first. Both must be writable by this OS user only (plus SYSTEM and
// administrators on Windows), so no other user can swap the file after the
// hash check or plant a dependency beside it. It returns the model path, the
// exact tokenizer bytes and the verified library path.
func bundledRuntime(root string, profile bundled.Profile) (modelPath string, tokenizer []byte, libraryPath string, err error) {
	modelPath, tokenizerPath, libraryPath, librarySize, librarySHA, err := bundledModelPaths(root, profile)
	if err != nil {
		return "", nil, "", err
	}
	if _, err := os.Lstat(libraryPath); err != nil {
		return "", nil, "", notesSemanticFileError(err)
	}
	if store.VerifyLocalPrivateFile(libraryPath) != nil {
		return "", nil, "", notesemantic.StartupFailure(notesemantic.ReasonRuntimeAccess)
	}
	if err = verifyNotesSemanticFile(libraryPath, librarySize, librarySHA); err != nil {
		return "", nil, "", err
	}
	if _, err := os.Lstat(tokenizerPath); err != nil {
		return "", nil, "", notesSemanticFileError(err)
	}
	tokenizer, err = readCutoverModelFile(tokenizerPath, profile.TokenizerSize)
	if err != nil {
		return "", nil, "", notesSemanticUnavailable()
	}
	return modelPath, tokenizer, libraryPath, nil
}

// openPinnedGTE opens the pinned GTE multilingual base INT8 model.
func openPinnedGTE(root string) (*gte.Adapter, error) {
	modelPath, tokenizer, libraryPath, err := bundledRuntime(root, bundled.GTE())
	if err != nil {
		return nil, err
	}
	pins := gte.PinnedManifest()
	provider, err := gte.OpenProvider(modelPath, ortcgo.Options{LibraryPath: libraryPath, ExpectVersion: notesSemanticRuntimeVersion, IntraOpThreads: 1, InterOpThreads: 1}, pins)
	if err != nil {
		return nil, notesSemanticProviderError(err)
	}
	adapter, err := gte.New(gte.Config{Provider: provider, TokenizerJSON: tokenizer, Manifest: pins})
	if err != nil {
		_ = provider.Close()
		return nil, notesSemanticUnavailable()
	}
	return adapter, nil
}

// openPinnedE5 opens the pinned multilingual E5 model, the bundled model of
// earlier releases. It is kept for the future selectable model (TASK-161);
// this program opens only bundled.Installed().
func openPinnedE5(root string) (*e5.Adapter, error) {
	modelPath, tokenizer, libraryPath, err := bundledRuntime(root, bundled.E5())
	if err != nil {
		return nil, err
	}
	pins := e5.PinnedManifest()
	provider, err := e5.OpenProvider(modelPath, ortcgo.Options{LibraryPath: libraryPath, ExpectVersion: notesSemanticRuntimeVersion, IntraOpThreads: 1, InterOpThreads: 1}, pins)
	if err != nil {
		return nil, notesSemanticProviderError(err)
	}
	adapter, err := e5.New(e5.Config{Provider: provider, TokenizerJSON: tokenizer, Manifest: pins})
	if err != nil {
		_ = provider.Close()
		return nil, notesSemanticUnavailable()
	}
	return adapter, nil
}

// notesSemanticSource feeds the RAM index from the serving Store, as the
// local owner, for the served project only.
type notesSemanticSource struct {
	db             *store.Store
	owner, project string
}

func (s notesSemanticSource) NotePage(ctx context.Context, after string, known func(string) bool) ([]notesemantic.Note, string, error) {
	entries, next, err := s.db.ReportedNoteIndexPage(ctx, s.owner, s.project, after, known)
	if err != nil {
		return nil, "", err
	}
	notes := make([]notesemantic.Note, len(entries))
	for i, entry := range entries {
		notes[i] = notesemantic.Note{Evidence: entry.Evidence, Text: entry.Text}
	}
	return notes, next, nil
}

// StartNotesSemantic starts the optional semantic stage of reported-note
// search over db's project for the local owner. root names the directory that
// holds the pinned .local/ artifacts. The index is "warming" until its first
// complete pass and "unavailable" if any artifact is absent or wrong; search
// is then exact-then-lexical. The caller closes it before db.
func StartNotesSemantic(ctx context.Context, db *store.Store, project, root string) (*notesemantic.Index, error) {
	principal, err := store.LocalPrincipal()
	if err != nil {
		return nil, err
	}
	return notesemantic.Start(ctx, principal, project, func() (notesemantic.Embedder, error) { return openNotesSemanticModel(root) }, notesSemanticSource{db: db, owner: principal, project: project}), nil
}
