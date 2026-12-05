// Package snapshot is the snapshot command of the Solo executable: create a
// verified private copy of the installation's store, verify a copy offline,
// and restore a copy into a new Solo data folder.
package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/admin"
	"github.com/ajadi/quipu3/server/solosettings"
)

const help = `quipu3 snapshot create --data-dir DIRECTORY --out NEW-FILE
quipu3 snapshot verify --file FILE
quipu3 snapshot restore --file FILE --data-dir NEW-DIRECTORY --erasure-head none|SEQUENCE:SHA256 [--erasure-journal FILE]

create   asks whoever owns the store (this command when nothing serves it, a
         running solo-serve, or the running shared host) for a consistent copy,
         and writes it with NEW-FILE.manifest.json. Both files are new and private.
verify   checks a copy without serving it: manifest, hash, identity, schema,
         SQLite integrity, foreign keys, search index, embeddings and model.
restore  creates a new Solo data folder from a verified copy. Device access in
         the copy is disabled; enroll devices again. --erasure-head states the
         latest erasure journal head of this memory: "none" when it never
         recorded an erasure (Quipu Solo itself cannot erase), otherwise
         SEQUENCE:SHA256 together with --erasure-journal, the installation's
         erasure journal file.
The JSON result never contains memory content.`

// Run executes one snapshot subcommand; version and commit stamp manifests.
func Run(ctx context.Context, args []string, out, diagnostics io.Writer, version, commit string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || len(args) == 2 && args[1] == "--help" {
		fmt.Fprintln(out, help)
		return 0
	}
	result, err := run(ctx, args, version, commit)
	if result != nil {
		if e := json.NewEncoder(out).Encode(result); e != nil && err == nil {
			err = e
		}
	}
	if err != nil {
		_ = json.NewEncoder(diagnostics).Encode(map[string]any{"error": api.PublicError(err)})
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string, version, commit string) (any, error) {
	fs := flag.NewFlagSet("snapshot "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var data, out, file, head, journal string
	switch args[0] {
	case "create":
		fs.StringVar(&data, "data-dir", "", "Solo data directory")
		fs.StringVar(&out, "out", "", "new private snapshot file")
	case "verify":
		fs.StringVar(&file, "file", "", "snapshot file")
	case "restore":
		fs.StringVar(&file, "file", "", "snapshot file")
		fs.StringVar(&data, "data-dir", "", "new Solo data directory")
		fs.StringVar(&head, "erasure-head", "", "none or SEQUENCE:SHA256")
		fs.StringVar(&journal, "erasure-journal", "", "erasure journal file")
	default:
		return nil, domain.Invalid("snapshot requires create, verify or restore")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return nil, domain.Invalid("invalid snapshot flags; use quipu3 snapshot --help")
	}
	for _, p := range []string{data, out, file, journal} {
		if p != "" && (!filepath.IsAbs(p) || strings.ContainsAny(p, "\r\n\x00")) {
			return nil, domain.Invalid("snapshot paths must be absolute")
		}
	}
	switch args[0] {
	case "create":
		if data == "" || out == "" {
			return nil, domain.Invalid("create requires --data-dir and --out")
		}
		return create(ctx, data, filepath.Clean(out), version, commit)
	case "verify":
		if file == "" {
			return nil, domain.Invalid("verify requires --file")
		}
		v, err := cli.SnapshotVerify(ctx, filepath.Clean(file))
		if err == nil && v.Verdict != "valid" {
			return v, domain.Fail("integrity_failure", "the snapshot is invalid: "+strings.Join(v.Reasons, ","))
		}
		return v, err
	default:
		if file == "" || data == "" || head == "" {
			return nil, domain.Invalid("restore requires --file, --data-dir and --erasure-head")
		}
		return restore(ctx, filepath.Clean(file), filepath.Clean(data), head, journal)
	}
}

type created struct {
	Status       string                   `json:"status"`
	File         string                   `json:"file"`
	ManifestFile string                   `json:"manifest_file"`
	Route        string                   `json:"route"`
	ContentProof string                   `json:"content_proof"`
	Snapshot     domain.SoloSnapshotFacts `json:"snapshot"`
}

func create(ctx context.Context, data, out, version, commit string) (any, error) {
	c, err := solosettings.Read(data)
	if err != nil {
		return nil, err
	}
	if out, err = cli.SnapshotDestination(out); err != nil {
		return nil, err
	}
	head, err := cli.SnapshotErasureJournalHead(ctx, c.Database(), c.CoreID)
	if err != nil {
		return nil, err
	}
	facts, route, err := cli.SnapshotCreate(ctx, c.Project(), out, c.Mode == "local")
	if _, owned := store.OwnedElsewhere(err); owned && c.Mode == "shared" {
		facts, err = fromSharedHost(ctx, c, out)
		route = cli.SnapshotRouteShared
	}
	if err != nil {
		return nil, err
	}
	if facts.CoreID != c.CoreID {
		return nil, errors.Join(domain.Fail("integrity_failure", "the snapshot is of another Core"), store.RemoveSoloSnapshotCopy(out, facts.Bytes, facts.SHA256))
	}
	manifest := cli.NewSnapshotManifest(facts, route, filepath.Base(out), version, commit, head)
	if err = cli.PublishSnapshotManifest(out, manifest); err != nil {
		return nil, errors.Join(err, store.RemoveSoloSnapshotCopy(out, facts.Bytes, facts.SHA256))
	}
	return created{Status: "created", File: out, ManifestFile: cli.SnapshotManifestPath(out), Route: route, ContentProof: manifest.ContentProof, Snapshot: facts}, nil
}

// fromSharedHost asks the running shared host for a copy in the owner root
// and moves it to out. The file it names must be a snapshot file directly in
// the local owner root, of exactly the bytes its metadata states.
func fromSharedHost(ctx context.Context, c solosettings.Config, out string) (domain.SoloSnapshotFacts, error) {
	var zero domain.SoloSnapshotFacts
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return zero, err
	}
	var frame bytes.Buffer
	if err = admin.SnapshotCommand(ctx, c.Project(), c.Database(), &frame); err != nil {
		return zero, err
	}
	var receipt struct {
		Status   string                   `json:"status"`
		File     string                   `json:"file"`
		Snapshot domain.SoloSnapshotFacts `json:"snapshot"`
	}
	unknown := unavailable("the shared host's snapshot receipt is not valid; its outcome is unknown")
	if domain.DecodeExactJSON(frame.Bytes(), &receipt, 16384) != nil || receipt.Status != "minted" || receipt.Snapshot.CoreID != c.CoreID {
		return zero, unknown
	}
	name := filepath.Base(receipt.File)
	id := strings.TrimSuffix(strings.TrimPrefix(name, "snapshot-"), ".db")
	if filepath.Dir(receipt.File) != root || domain.ValidateID(id) != nil || name != "snapshot-"+id+".db" {
		return zero, unknown
	}
	if err = store.PublishSoloSnapshotCopy(ctx, receipt.File, out, receipt.Snapshot.Bytes, receipt.Snapshot.SHA256); err != nil {
		return zero, err
	}
	_ = store.RemoveSoloSnapshotCopy(receipt.File, receipt.Snapshot.Bytes, receipt.Snapshot.SHA256)
	return receipt.Snapshot, nil
}

type restored struct {
	Status              string                       `json:"status"`
	DataDir             string                       `json:"data_dir"`
	CoreID              string                       `json:"core_id"`
	ProjectID           string                       `json:"project_id"`
	SnapshotCreatedAt   string                       `json:"snapshot_created_at,omitempty"`
	RecoveryCutoff      domain.SoloSnapshotFacts     `json:"recovery_cutoff"`
	ErasureHead         cli.SnapshotErasureHead      `json:"erasure_head"`
	AuditID             string                       `json:"restore_audit_id"`
	ClientGrantsRevoked int64                        `json:"client_grants_disabled"`
	Embeddings          string                       `json:"embeddings"`
	Validation          domain.SoloRestoreValidation `json:"validation"`
	Uncertainty         []string                     `json:"uncertainty"`
	Next                []string                     `json:"next"`
}

func restore(ctx context.Context, file, data, head, journal string) (any, error) {
	stated, err := cli.ParseSnapshotErasureHead(head)
	if err != nil {
		return nil, err
	}
	if (stated == nil) != (journal == "") {
		return nil, domain.Invalid("--erasure-journal is required with a SEQUENCE:SHA256 head and not allowed with none")
	}
	v, err := cli.SnapshotVerify(ctx, file)
	if err != nil {
		return nil, err
	}
	if v.Verdict != "valid" || v.Verification.Facts == nil {
		return v, domain.Fail("integrity_failure", "the snapshot is invalid and nothing was restored: "+strings.Join(v.Reasons, ","))
	}
	facts := *v.Verification.Facts
	if len(facts.Projects) != 1 {
		return nil, unavailable("the snapshot registers " + strconv.Itoa(len(facts.Projects)) + " projects; a Solo data folder serves exactly one")
	}
	if facts.ReceiptCutoff > 0 && (stated == nil || stated.Sequence < facts.ReceiptCutoff) {
		return nil, domain.Fail("conflict", "the snapshot already holds erasure receipts up to "+strconv.FormatInt(facts.ReceiptCutoff, 10)+"; state the installation's erasure journal head and file: known erasures are never undone")
	}
	var done cli.SnapshotRestored
	c, err := solosettings.PublishRestored(ctx, data, facts.CoreID, facts.Projects[0], func(database string) error {
		var e error
		done, e = cli.SnapshotRestore(ctx, cli.SnapshotRestoreRequest{File: file, Database: database, Journal: journal, Head: stated, Facts: facts})
		return e
	})
	if err != nil {
		var typed *domain.Error
		if errors.As(err, &typed) {
			return nil, domain.Fail(typed.Code, "nothing was restored: "+typed.Message)
		}
		return nil, domain.Fail("not_available", "nothing was restored: "+err.Error())
	}
	out := restored{Status: "restored", DataDir: c.Data, CoreID: c.CoreID, ProjectID: c.ProjectID, RecoveryCutoff: facts, ErasureHead: done.ErasureHead, AuditID: done.AuditID, ClientGrantsRevoked: done.ClientGrantsRevoked, Embeddings: v.Embeddings, Validation: done.Validation}
	when := "when the snapshot was made"
	if v.Recorded != nil {
		out.SnapshotCreatedAt = v.Recorded.CreatedAt.Format("2006-01-02T15:04:05Z")
		when = "at " + out.SnapshotCreatedAt
	}
	out.Uncertainty = []string{
		"This memory is as it was " + when + ". Anything written after that is not in it and cannot be recovered from this snapshot.",
		"Erasures recorded up to erasure journal sequence " + strconv.FormatInt(done.ErasureHead.Sequence, 10) + " stay erased. You stated that no later erasure exists; that statement is recorded with the restore.",
		"Device access recorded in the snapshot is disabled (" + strconv.FormatInt(done.ClientGrantsRevoked, 10) + " active device grants revoked); no device can use it until you enroll it again.",
	}
	out.Next = []string{
		"Do not run the original installation of this memory beside this one: one memory has one owner at a time.",
		"Point your clients at this data folder: quipu3 agent-setup --client claude|codex --data-dir " + c.Data,
		"To share it again, choose shared mode in Settings (quipu3 settings apply --data-dir " + c.Data + " --mode shared ...) and enroll each device again with quipu3 device enroll.",
	}
	return out, nil
}

func unavailable(message string) error { return domain.Fail("not_available", message) }
