package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/store"
)

const intakeUsage = `quipu3 intake <submit|types|stats> [flags]
  submit  validate and durably admit one activity envelope (--file FILE or --stdin)
  types   list the envelope version and the registered event types
  stats   print the admitted count and each consumer's undelivered backlog
submit and stats select the Core like other commands (--project, --scope, --db).
The source of every submitted envelope is local:cli; an envelope cannot name it.
See docs/contracts/event-intake.md.`

// intakeSource is the authenticated namespace of this in-process adapter.
// Trusted composition supplies it; no envelope field or flag can override it.
const intakeSource = "local:cli"

func runIntake(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return domain.Invalid("intake requires a subcommand; use quipu3 intake --help")
	}
	sub := args[0]
	if sub == "--help" || sub == "help" {
		_, err := io.WriteString(out, intakeUsage+"\n")
		return err
	}
	switch sub {
	case "submit", "types", "stats":
	default:
		return domain.Invalid("unknown intake subcommand")
	}
	fs := flag.NewFlagSet("intake "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var project, scope, dbPath, file string
	var fromStdin bool
	if sub != "types" {
		fs.StringVar(&project, "project", "", "project directory")
		fs.StringVar(&scope, "scope", "project", "project or global Core binding")
		fs.StringVar(&dbPath, "db", "", "explicit database file")
	}
	if sub == "submit" {
		fs.StringVar(&file, "file", "", "envelope JSON file")
		fs.BoolVar(&fromStdin, "stdin", false, "read the envelope from stdin")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil {
		return domain.Invalid("invalid intake flags; use --help")
	}
	if fs.NArg() != 0 {
		return domain.Invalid("unexpected positional arguments")
	}
	if sub == "types" {
		return json.NewEncoder(out).Encode(map[string]any{"envelope_version": intake.EnvelopeVersion, "event_types": intake.Types()})
	}
	var raw []byte
	if sub == "submit" {
		if (file != "") == fromStdin {
			return domain.Invalid("provide exactly one of --file or --stdin")
		}
		reader := in
		if file != "" {
			f, err := os.Open(file)
			if err != nil {
				return domain.Invalid("intake envelope file is unreadable")
			}
			defer f.Close()
			reader = f
		}
		var err error
		if raw, err = io.ReadAll(io.LimitReader(reader, intake.MaxEnvelopeBytes+1)); err != nil {
			return domain.Invalid("intake envelope is unreadable")
		}
		if len(raw) > intake.MaxEnvelopeBytes {
			return domain.Invalid("event intake: envelope must be non-empty and at most 64 KiB")
		}
		// Validate and apply the default WritePolicy (the one the service
		// composed below uses) before any Core is opened, locked or migrated.
		if _, err = api.CheckIntakeEnvelope(ctx, nil, raw); err != nil {
			return err
		}
	}
	loc, err := resolve(project, scope, dbPath, false)
	if err != nil {
		return err
	}
	if loc.connection.Mode == "remote" {
		return domain.Fail("not_available", "configured remote Core is unavailable in this build")
	}
	db, err := store.OpenOwned(ctx, loc.dbPath, false)
	if err != nil {
		return err
	}
	defer db.Close()
	service := api.New(db, nil)
	if loc.scope.Mode == "project" {
		// The same binding checks as the data commands: the configured Core
		// identity and a project registered in that Core.
		if loc.connection.CoreID != db.Identity() {
			return domain.Invalid("project configuration does not match the selected Core identity")
		}
		if _, err = service.Discover(ctx, api.DiscoveryRequest{CoreID: loc.connection.CoreID, ProjectID: loc.scope.ProjectID}); err != nil {
			return err
		}
	}
	if sub == "stats" {
		stats, err := service.IntakeStats(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"intake": stats})
	}
	receipt, err := service.Intake(ctx, intakeSource, raw)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"receipt": receipt})
}
