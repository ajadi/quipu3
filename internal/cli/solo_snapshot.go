package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed/artifacts"
	"github.com/ajadi/quipu3/internal/embed/bundled"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/store"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Snapshot command line (solo-operations-v1, "Snapshot and restore"). Paths
// come from the local command line and the installation layout, never from
// operation JSON. The owner of the store mints the copy: this process when
// nothing serves the Core, a running solo-serve through its local attach
// channel, or (composed by the server module) the shared host through its
// private owner channel.

const (
	SnapshotManifestSchema = "quipu-solo-snapshot-manifest/v1"
	snapshotManifestLimit  = 64 << 10
	SnapshotRouteOffline   = "offline_owner"
	SnapshotRouteAttached  = "local_solo_serve"
	SnapshotRouteShared    = "shared_host"
)

// SnapshotManifest describes a published snapshot file. Every value is
// metadata; memory content never appears in it.
type SnapshotManifest struct {
	Schema         string                   `json:"schema"`
	CreatedAt      time.Time                `json:"created_at"`
	ProductVersion string                   `json:"product_version"`
	SourceCommit   string                   `json:"source_commit,omitempty"`
	Route          string                   `json:"route"`
	File           string                   `json:"file"`
	ContentProof   string                   `json:"content_proof"`
	Snapshot       domain.SoloSnapshotFacts `json:"snapshot"`
	InstalledModel domain.EmbeddingIdentity `json:"installed_embedding_identity"`
	// Components lists what the snapshot does NOT contain and the installed
	// package must supply to use semantic search on a restored store.
	Components []SnapshotComponent `json:"components_not_included"`
	Journals   []SnapshotJournal   `json:"journals"`
	// ErasureHead is the head of the installation's independent erasure
	// journal when the snapshot was made. Only the owner can state at restore
	// that no later erasure exists; this value alone cannot.
	ErasureHead   *SnapshotErasureHead `json:"erasure_journal_head_at_creation,omitempty"`
	TemporaryDisk SnapshotDisk         `json:"temporary_disk"`
}

type SnapshotComponent struct {
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type SnapshotJournal struct {
	Name      string `json:"name"`
	Treatment string `json:"treatment"`
}

type SnapshotErasureHead struct {
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
}

// SnapshotDisk is the temporary space each step needs beside its files.
type SnapshotDisk struct {
	CreateStagingBytes  int64 `json:"create_staging_bytes"`
	VerifyScratchBytes  int64 `json:"verify_scratch_bytes"`
	RestoreStagingBytes int64 `json:"restore_staging_bytes"`
	RestoredStoreBytes  int64 `json:"restored_store_bytes"`
}

// NewSnapshotManifest describes facts minted by route.
func NewSnapshotManifest(facts domain.SoloSnapshotFacts, route, file, version, commit string, head *SnapshotErasureHead) SnapshotManifest {
	return SnapshotManifest{Schema: SnapshotManifestSchema, CreatedAt: time.Now().UTC().Truncate(time.Second), ProductVersion: version, SourceCommit: commit, Route: route, File: file,
		ContentProof: domain.SoloSnapshotContentProofNotRun, Snapshot: facts, InstalledModel: bundled.Installed().Identity, Components: snapshotComponents(), Journals: []SnapshotJournal{
			{"sqlite_wal", "folded into the copy: VACUUM INTO copies every committed transaction, including those still in the WAL; the copy has no WAL"},
			{"sqlite_shm", "not copied: SQLite rebuilds it"},
			{"erasure_journal", "not included: restore never takes erasure completeness from a file that travels with the snapshot; its head at creation is recorded here and the owner states the head at restore"},
			{"integrity_and_restore_artifacts", "not included: they belong to the installation that made them"},
		}, ErasureHead: head, TemporaryDisk: SnapshotDisk{CreateStagingBytes: facts.Bytes, VerifyScratchBytes: facts.Bytes, RestoreStagingBytes: facts.Bytes, RestoredStoreBytes: facts.Bytes}}
}

// snapshotComponents lists the pinned native and model artifacts of this
// platform: the installed bundled model, its tokenizer and ONNX Runtime.
func snapshotComponents() []SnapshotComponent {
	out := []SnapshotComponent{}
	manifest, err := artifacts.Load()
	if err != nil {
		return out
	}
	selected, err := manifest.ForPlatform(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		return out
	}
	installed := bundled.Installed()
	for _, a := range selected {
		switch {
		case a.Name == installed.ModelArtifact:
			out = append(out, SnapshotComponent{a.Name, installed.Purpose, a.SHA256, a.Size})
		case a.Name == installed.TokenizerArtifact:
			out = append(out, SnapshotComponent{a.Name, "embedding tokenizer", a.SHA256, a.Size})
		case strings.HasPrefix(a.Name, "onnxruntime-") && a.Archive != nil && len(a.Archive.Files) == 1:
			f := a.Archive.Files[0]
			out = append(out, SnapshotComponent{filepath.Base(f.Destination), "ONNX Runtime " + notesSemanticRuntimeVersion, f.SHA256, f.Size})
		}
	}
	return out
}

func SnapshotManifestPath(file string) string { return file + ".manifest.json" }

// ReadSnapshotManifest reads the manifest beside file; ok is false when there
// is none.
func ReadSnapshotManifest(file string) (m SnapshotManifest, ok bool, err error) {
	path := SnapshotManifestPath(file)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > snapshotManifestLimit {
		return m, false, domain.Invalid("the snapshot manifest is not a bounded regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, false, err
	}
	if domain.DecodeExactJSON(raw, &m, snapshotManifestLimit) != nil || m.Schema != SnapshotManifestSchema {
		return m, false, domain.Invalid("the snapshot manifest is not a Quipu snapshot manifest")
	}
	return m, true, nil
}

// writeSnapshotPrivateNew writes a new private file without replacing one.
func writeSnapshotPrivateNew(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return domain.Fail("conflict", "destination already exists")
		}
		return err
	}
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// PublishSnapshotManifest publishes the manifest beside the published copy,
// staged and hard-linked like the copy itself, so a kill never leaves a
// partial manifest under its name (TASK-162).
func PublishSnapshotManifest(file string, m SnapshotManifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil || len(raw) > snapshotManifestLimit {
		return domain.Fail("backpressure", "the snapshot manifest exceeds its bound")
	}
	return store.PublishSoloSnapshotManifest(SnapshotManifestPath(file), append(raw, '\n'))
}

// SnapshotDestination checks an --out or --data-dir path: absolute, new, in a
// directory private to the local owner (the device package rule).
func SnapshotDestination(path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n\x00") || filepath.Clean(path) != path {
		return "", domain.Invalid("an absolute, clean path is required")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		message := "the path must be new: " + path
		if _, e := os.Lstat(SnapshotManifestPath(path)); errors.Is(e, os.ErrNotExist) {
			// A create killed between publishing the copy and its manifest.
			message += "; if an earlier create was interrupted it may have left a complete copy here without its manifest: check it with snapshot verify, then remove it or choose another path"
		}
		return "", domain.Fail("conflict", message)
	}
	if _, err := os.Lstat(SnapshotManifestPath(path)); !errors.Is(err, os.ErrNotExist) {
		return "", domain.Fail("conflict", "the manifest path must be new: "+SnapshotManifestPath(path))
	}
	if err := store.EnsureLocalPrivateDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	return path, nil
}

// SnapshotErasureJournalHead reads the head of the installation's erasure
// journal beside db, or nil when the installation has none yet.
func SnapshotErasureJournalHead(ctx context.Context, db, core string) (*SnapshotErasureHead, error) {
	layout, err := soloServeLayout(db)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(layout.journal); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	head, err := store.ReadSoloErasureJournalHead(ctx, layout.journal, core)
	if err != nil {
		return nil, err
	}
	return &SnapshotErasureHead{Sequence: head.Sequence, Hash: head.Hash}, nil
}

// SnapshotCreate mints a snapshot of the project's store at out (a path
// SnapshotDestination accepted). The store is opened as its exclusive local
// owner when nothing serves it; when a local solo-serve owns it and attach is
// true, that process mints it through its local channel. Any other owner is
// returned as store.OwnedElsewhere for the caller's own route.
func SnapshotCreate(ctx context.Context, project, out string, attach bool) (domain.SoloSnapshotFacts, string, error) {
	var zero domain.SoloSnapshotFacts
	loc, err := resolve(project, "project", "", false)
	if err != nil {
		return zero, "", err
	}
	if loc.connection.Mode != "local" || loc.newConfig != nil {
		return zero, "", soloSnapshotUnavailable("snapshot requires an initialized local Core")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return zero, "", err
	}
	scope := "project:" + loc.scope.ProjectID
	db, err := store.OpenLocalOwned(ctx, loc.dbPath, false)
	if err == nil {
		defer db.Close()
		if db.Identity() != loc.connection.CoreID {
			return zero, "", domain.Invalid("project configuration does not match the selected Core identity")
		}
		if err = db.VerifyLocalOwner(principal); err != nil {
			return zero, "", err
		}
		service, err := api.NewAuthorized(db, localOwner{principal: principal, store: db}, nil)
		if err != nil {
			return zero, "", err
		}
		if err = bootstrapOwner(ctx, db, service, principal); err != nil {
			return zero, "", err
		}
		facts, err := service.MintSoloSnapshotFile(ctx, scope, out)
		return facts, SnapshotRouteOffline, err
	}
	owned, held := store.OwnedElsewhere(err)
	if !held {
		return zero, "", err
	}
	if owned != loc.connection.CoreID {
		return zero, "", domain.Invalid("project configuration does not match the selected Core identity")
	}
	if !attach {
		return zero, "", err
	}
	facts, err := snapshotAttached(ctx, loc.dbPath, owned, scope, out)
	return facts, SnapshotRouteAttached, err
}

// snapshotAttached asks the running solo-serve that owns core to mint the
// snapshot operation, then moves its private artifact to out. The artifact
// path comes from this installation's layout and the receipt's artifact ID.
func snapshotAttached(ctx context.Context, db, core, scope, out string) (domain.SoloSnapshotFacts, error) {
	var zero domain.SoloSnapshotFacts
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return zero, err
	}
	layout, err := soloServeLayout(db)
	if err != nil {
		return zero, err
	}
	conn, err := soloAttachDial(ctx, root, core)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	session, err := protocol.NewClient(&protocol.Implementation{Name: "quipu3-snapshot", Version: "1"}, nil).Connect(ctx, &protocol.IOTransport{Reader: conn, Writer: conn}, nil)
	if err != nil {
		return zero, soloSnapshotUnavailable("the local solo-serve did not accept the snapshot session")
	}
	defer session.Close()
	command, err := api.NewID()
	if err != nil {
		return zero, err
	}
	request := map[string]any{"version": domain.SoloOperationsVersion, "operation": "snapshot", "selector": scopepolicy.Selector{CurrentProject: scope, Consumer: "snapshot"}, "command_id": command, "arguments": map[string]any{}}
	var receipt domain.SoloSnapshotReceipt
	for deadline := time.Now().Add(time.Minute); ; {
		reply, err := session.CallTool(ctx, &protocol.CallToolParams{Name: "quipu_operations", Arguments: map[string]any{"version": memmcp.ExplicitToolsVersion, "request": request}})
		if err != nil {
			return zero, soloSnapshotUnavailable("the snapshot outcome is unknown; list the destination before retrying")
		}
		if len(reply.Content) != 1 {
			return zero, soloSnapshotUnavailable("the local solo-serve returned no snapshot receipt")
		}
		text, ok := reply.Content[0].(*protocol.TextContent)
		if !ok {
			return zero, soloSnapshotUnavailable("the local solo-serve returned no snapshot receipt")
		}
		if reply.IsError {
			var refusal struct {
				Error domain.Error `json:"error"`
			}
			if json.Unmarshal([]byte(text.Text), &refusal) != nil || refusal.Error.Code == "" {
				return zero, soloSnapshotUnavailable("the local solo-serve refused the snapshot")
			}
			// Retried with the same command identity, as every command is.
			if (refusal.Error.Code == "busy" || refusal.Error.Code == "backpressure" && refusal.Error.Message != "storage is full") && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return zero, domain.Fail(refusal.Error.Code, refusal.Error.Message)
		}
		if json.Unmarshal([]byte(text.Text), &receipt) != nil || receipt.CommandID != command || domain.ValidateSoloID(receipt.ArtifactID) != nil || receipt.Snapshot.CoreID != core {
			return zero, soloSnapshotUnavailable("the snapshot receipt does not match its request")
		}
		break
	}
	artifact, err := store.SoloSnapshotArtifactPath(layout.integrity, receipt.ArtifactID)
	if err != nil {
		return zero, err
	}
	if err = store.PublishSoloSnapshotCopy(ctx, artifact, out, receipt.Snapshot.Bytes, receipt.Snapshot.SHA256); err != nil {
		return zero, err
	}
	// The published copy is the user's; the server keeps only the receipt.
	// command.status then reports the artifact as no longer available.
	_ = store.RemoveSoloSnapshotCopy(artifact, receipt.Snapshot.Bytes, receipt.Snapshot.SHA256)
	return receipt.Snapshot, nil
}

// SnapshotVerification is the offline verdict on a snapshot file together
// with its manifest, if any.
type SnapshotVerification struct {
	Verdict      string                          `json:"verdict"`
	Reasons      []string                        `json:"reasons"`
	Manifest     string                          `json:"manifest"`
	Embeddings   string                          `json:"embeddings"`
	Verification domain.SoloSnapshotVerification `json:"verification"`
	Recorded     *SnapshotManifest               `json:"recorded_manifest,omitempty"`
}

// SnapshotVerify checks file without serving it, on a scratch copy in the
// local owner's private directory.
func SnapshotVerify(ctx context.Context, file string) (SnapshotVerification, error) {
	var out SnapshotVerification
	if !filepath.IsAbs(file) {
		return out, domain.Invalid("an absolute snapshot file is required")
	}
	scratch, err := store.LocalOwnerRoot()
	if err != nil {
		return out, err
	}
	v, err := store.VerifySoloSnapshot(ctx, file, scratch, bundled.Installed().Identity)
	if err != nil {
		return out, err
	}
	out = SnapshotVerification{Verdict: v.Verdict, Reasons: append([]string{}, v.Reasons...), Manifest: "absent", Verification: v}
	m, ok, err := ReadSnapshotManifest(file)
	switch {
	case err != nil:
		out.Manifest = "unreadable"
		out.Reasons = append(out.Reasons, "manifest_unreadable")
	case ok:
		out.Recorded = &m
		out.Manifest = "matches"
		if v.Facts == nil || m.Snapshot.SHA256 != v.Facts.SHA256 || m.Snapshot.Bytes != v.Facts.Bytes || m.Snapshot.CoreID != v.Facts.CoreID || m.Snapshot.SchemaVersion != v.Facts.SchemaVersion || m.Snapshot.LedgerSHA256 != v.Facts.LedgerSHA256 {
			out.Manifest = "differs"
			out.Reasons = append(out.Reasons, "manifest_mismatch")
		}
	}
	switch v.Model {
	case "no_embeddings":
		out.Embeddings = "the snapshot holds no embeddings"
	case "embeddings_reusable":
		out.Embeddings = "embeddings reusable: every generation was made by the installed package's pinned model"
	case "model_differs":
		out.Embeddings = "embeddings not reusable: a generation was made by a model other than the installed package's pinned model; after a restore, search by meaning stays off for that memory (words still work) and the stored vectors are kept unchanged"
	}
	if len(out.Reasons) > 0 {
		out.Verdict = "invalid"
	}
	return out, nil
}

// SnapshotRestoreRequest is the owner's restore of a verified snapshot into
// a new store path. Head is the owner's statement of the latest erasure
// journal head of this Core: nil means the owner states that no erasure was
// ever recorded; otherwise Journal is a copy of that independent journal.
type SnapshotRestoreRequest struct {
	File, Database, Journal string
	Head                    *SnapshotErasureHead
	Facts                   domain.SoloSnapshotFacts
}

// SnapshotRestored is what a restore established about the new store.
type SnapshotRestored struct {
	AuditID             string                       `json:"audit_id"`
	Disposition         string                       `json:"disposition"`
	ErasureHead         SnapshotErasureHead          `json:"erasure_head"`
	ClientGrantsRevoked int64                        `json:"client_grants_disabled"`
	Validation          domain.SoloRestoreValidation `json:"validation"`
}

// SnapshotRestore restores a verified snapshot into r.Database through the
// existing guarded restore (store.RestoreErasure): known erasure receipts are
// replayed against the owner-stated journal head, every snapshot client grant
// is revoked and every policy binding, grant and promotion is disabled. The
// published store is validated again, then the local owner is configured
// afresh (bound to this Core's identity scope, new grants) through the
// authenticated, WritePolicy-admitted configuration path. Nothing is
// published at r.Database unless the guarded restore succeeds; a later
// failure is reported and the caller removes the new folder.
func SnapshotRestore(ctx context.Context, r SnapshotRestoreRequest) (SnapshotRestored, error) {
	var out SnapshotRestored
	principal, err := store.LocalPrincipal()
	if err != nil {
		return out, err
	}
	layout, err := soloServeLayout(r.Database)
	if err != nil {
		return out, err
	}
	if err = store.EnsureLocalPrivateDir(layout.root); err != nil {
		return out, err
	}
	head := store.ErasureJournalHead{CoreID: r.Facts.CoreID, Hash: strings.Repeat("0", 64)}
	if r.Head == nil {
		if r.Journal != "" {
			return out, domain.Invalid("a supplied erasure journal needs its stated head")
		}
		// The owner's statement: this Core never recorded an erasure.
		if err = store.CreateSoloErasureJournal(ctx, layout.journal, r.Facts.CoreID); err != nil {
			return out, err
		}
	} else {
		raw, err := os.ReadFile(r.Journal)
		if err != nil {
			return out, err
		}
		if err = writeSnapshotPrivateNew(layout.journal, raw); err != nil {
			return out, err
		}
		head.Sequence, head.Hash = r.Head.Sequence, r.Head.Hash
	}
	owner := func(call context.Context, expected string) error {
		if expected != principal {
			return domain.Fail("policy_rejected", "restore owner changed")
		}
		return call.Err()
	}
	result, err := store.RestoreErasure(ctx, principal, store.ErasureRestoreRequest{Snapshot: r.File, Destination: r.Database, CoreID: r.Facts.CoreID, SnapshotSHA256: r.Facts.SHA256, SnapshotCutoff: r.Facts.ReceiptCutoff, Journal: layout.journal, Head: head}, owner, api.CutoverAdmission(nil))
	if err != nil {
		return out, err
	}
	defer result.Store.Close()
	out.AuditID, out.Disposition = result.AuditID, result.Disposition
	out.ErasureHead = SnapshotErasureHead{Sequence: result.Head.Sequence, Hash: result.Head.Hash}
	out.ClientGrantsRevoked = r.Facts.ClientGrants.Active
	if out.Validation, err = result.Store.ValidateSoloRestored(ctx); err != nil {
		return out, err
	}
	if err = store.SecureSoloRestoredStore(r.Database); err != nil {
		return out, err
	}
	if err = result.Store.VerifyLocalOwner(principal); err != nil {
		return out, err
	}
	service, err := api.NewAuthorized(result.Store, localOwner{principal: principal, store: result.Store}, nil)
	if err != nil {
		return out, err
	}
	if err = bootstrapRestoredOwner(ctx, result.Store, service, principal); err != nil {
		return out, err
	}
	return out, nil
}

// restoredOwnerReason marks the owner's fresh configuration after a restore.
const restoredOwnerReason = "snapshot restore: fresh local owner configuration"

// bootstrapRestoredOwner is the owner bootstrap of a restored store. The
// guarded restore marked every binding ambiguous; this binds only the local
// OS owner that ran the restore to this Core's identity scope again and
// issues its owner grants as new revisions. Other principals stay ambiguous,
// and client grants stay revoked.
func bootstrapRestoredOwner(ctx context.Context, s *store.Store, service *api.AuthorizedService, principal string) error {
	cfg, scopes, revision, err := s.AuthorizationConfiguration(ctx)
	if err != nil {
		return err
	}
	userScope := "user:" + s.Identity()
	rebound := false
	for i := range cfg.Bindings {
		b := &cfg.Bindings[i]
		if b.Principal == principal && b.Resolution == "ambiguous" && b.UserScope == "" {
			b.Resolution, b.UserScope, b.Revision, rebound = "bound", userScope, b.Revision+1, true
		}
	}
	change, err := planOwnerBootstrap(cfg, scopes, revision, principal, s.Identity(), time.Now())
	if err != nil {
		return err
	}
	if change == nil && rebound {
		change = &scopepolicy.ConfigurationChange{ExpectedRevision: revision, Policy: cfg, Actor: principal}
	}
	if change == nil {
		return nil
	}
	change.Reason = restoredOwnerReason
	_, err = service.Configure(ctx, *change)
	return err
}

// ParseSnapshotErasureHead parses the owner's --erasure-head statement:
// "none", or SEQUENCE:SHA256 of the independent journal's head.
func ParseSnapshotErasureHead(value string) (*SnapshotErasureHead, error) {
	if value == "none" {
		return nil, nil
	}
	seq, hash, ok := strings.Cut(value, ":")
	n, err := strconv.ParseInt(seq, 10, 64)
	if !ok || err != nil || n < 0 || len(hash) != 64 || strings.Trim(hash, "0123456789abcdef") != "" {
		return nil, domain.Invalid("--erasure-head is none or SEQUENCE:SHA256")
	}
	return &SnapshotErasureHead{Sequence: n, Hash: hash}, nil
}

func soloSnapshotUnavailable(message string) error { return domain.Fail("not_available", message) }
