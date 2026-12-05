package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/embed"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"github.com/ajadi/quipu3/internal/store"
)

// Cutover never resolves an ordinary project binding or opens a Core. Its
// explicit request names stopped sources, and store owns current authorization.
func runCutover(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && (args[0] == "apply" || args[0] == "resume" || args[0] == "rollback" || args[0] == "grant-probe") {
		return runCutoverExecution(ctx, args, in, out, store.ApplyCutover, store.ResumeCutover, store.RollbackCutover)
	}
	return runCutoverPreparation(ctx, args, in, out, store.ProbeCutover, store.PrepareCutover)
}

type cutoverForwardFunc func(context.Context, *store.CutoverReplayBundle, scopepolicy.Admission, map[int64]embed.Adapter) error
type cutoverRollbackFunc func(context.Context, *store.CutoverReplayBundle, scopepolicy.Admission) error

func runCutoverExecution(ctx context.Context, args []string, in io.Reader, out io.Writer, apply, resume cutoverForwardFunc, rollback cutoverRollbackFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	command := args[0]
	fs := flag.NewFlagSet("cutover "+command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bundlePath := fs.String("bundle", "", "exact retained replay JSON file; - reads stdin")
	modelsPath := fs.String("models", "", "explicit local ONNX models JSON file for vector regeneration")
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil || fs.NArg() != 0 || *bundlePath == "" {
		return domain.Invalid("invalid cutover flags; use --help")
	}
	reader, closeInput, err := openCutoverInput(*bundlePath, in)
	if err != nil {
		return err
	}
	defer closeInput()
	bundle, err := store.DecodeCutoverReplay(reader)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if (command == "rollback" || command == "grant-probe") && *modelsPath != "" {
		return domain.Invalid("this cutover command does not use models")
	}
	if command == "grant-probe" {
		result, err := store.ProbeCutoverGrants(ctx, bundle)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	var adapters map[int64]embed.Adapter
	if *modelsPath != "" {
		adapters, err = openCutoverModels(*modelsPath, bundle.Snapshot().Generations)
		if err != nil {
			return err
		}
		defer closeCutoverModels(adapters)
	}
	admission := api.CutoverAdmission(nil)
	switch command {
	case "apply":
		err = apply(ctx, bundle, admission, adapters)
	case "resume":
		err = resume(ctx, bundle, admission, adapters)
	case "rollback":
		err = rollback(ctx, bundle, admission)
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	status := "completed"
	if command == "rollback" {
		status = "rolled_back"
	}
	return json.NewEncoder(out).Encode(struct {
		Status string `json:"status"`
	}{status})
}

type cutoverProbeFunc func(context.Context, store.CutoverProbeRequest) (store.CutoverProbeResult, error)
type cutoverPrepareFunc func(context.Context, store.CutoverPrepareRequest, scopepolicy.Admission) (store.CutoverPreparation, error)

// Private seam for command-boundary tests, never a selectable authority source.
func runCutoverPreparation(ctx context.Context, args []string, in io.Reader, out io.Writer, probe cutoverProbeFunc, prepare cutoverPrepareFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		_, err := fmt.Fprintln(out, "quipu3 cutover <probe|prepare> --request FILE|- [--replay]\nquipu3 cutover grant-probe --bundle FILE|-\nquipu3 cutover <apply|resume> --bundle FILE|- [--models FILE]\nquipu3 cutover rollback --bundle FILE|-\nprobe: metadata binding for an administrator inventory grant.\nprepare: authorized discovery or a complete preparation report.\nprepare --replay: write only the exact ready replay bundle to stdout for retention.\ngrant-probe: manifest binding for administrator action grants; it grants nothing.\napply/resume: exact bundle, fresh authority and explicit local models for vector regeneration are required.")
		return err
	}
	command := args[0]
	if command != "probe" && command != "prepare" {
		return domain.Invalid("unknown cutover command")
	}
	fs := flag.NewFlagSet("cutover "+command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	requestPath := fs.String("request", "", "preparation JSON file; - reads stdin")
	var replayOnly bool
	if command == "prepare" {
		fs.BoolVar(&replayOnly, "replay", false, "emit only the exact ready replay bundle")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil || fs.NArg() != 0 || *requestPath == "" {
		return domain.Invalid("invalid cutover flags; use --help")
	}
	reader, closeInput, err := openCutoverInput(*requestPath, in)
	if err != nil {
		return err
	}
	defer closeInput()
	req, err := store.DecodeCutoverPrepare(reader)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if command == "probe" {
		result, err := probe(ctx, store.CutoverProbeRequest{Format: req.Format, Target: req.Target, Sources: req.Sources})
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	result, err := prepare(ctx, req, api.CutoverAdmission(nil))
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if replayOnly {
		if !result.Ready || result.Replay == nil {
			return domain.Invalid("cutover decisions are incomplete; run prepare without --replay")
		}
		raw, err := result.Replay.MarshalJSON()
		if err != nil {
			return err
		}
		n, err := out.Write(raw)
		if err == nil && n != len(raw) {
			return io.ErrShortWrite
		}
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func openCutoverInput(path string, in io.Reader) (io.Reader, func(), error) {
	if path == "-" {
		if in == nil {
			return nil, nil, domain.Invalid("cutover input is required")
		}
		return in, func() {}, nil
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > 64<<20 {
		return nil, nil, domain.Invalid("invalid or oversized cutover input")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, domain.Invalid("cannot read cutover input")
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		_ = f.Close()
		return nil, nil, domain.Invalid("invalid or oversized cutover input")
	}
	return f, func() { _ = f.Close() }, nil
}
