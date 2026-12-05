// Package notes is the notes command of the Solo executable: the owner
// confirms, expires or retracts a reported note without stopping the shared
// host.
package notes

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/admin"
	"github.com/ajadi/quipu3/server/solosettings"
)

const help = `quipu3 notes confirm --data-dir DIRECTORY --assertion-id UUID --expected-version N --statement TEXT [--acknowledge-protected-changes] [--command-id UUID]
quipu3 notes expire  --data-dir DIRECTORY --assertion-id UUID --expected-version N [--command-id UUID]
quipu3 notes retract --data-dir DIRECTORY --assertion-id UUID --expected-version N [--command-id UUID]

Owner only, on the host computer, as the OS user that owns the data folder.
--assertion-id and --expected-version are the note's source.id and
source.version from a quipu_notes_search result.

confirm  proposes the statement (at most 8192 bytes of text) as what you
         accept about the note, then accepts it: the two calls of the local
         procedure. If the statement changes a negation, number, version,
         condition or exception of the note, the command stops after the
         proposal and prints status "proposed" with its protected_changes;
         repeat it with --acknowledge-protected-changes to confirm.
expire   ends a note that was true (operation expire, reason retention_expired).
retract  withdraws a note that was wrong (operation retract, reason
         source_retracted).
Neither deletes anything. A device cannot run these commands.

The running shared host does the work; when nothing serves the data folder the
command opens it itself. A data folder served by a local client session
(solo-serve) is refused: use quipu_operations in that client.

--command-id is a lowercase UUID naming the command (a new one is chosen when
absent and printed). If the outcome is unknown, repeat exactly the same
command with the same --command-id: the first receipt is returned and nothing
is applied twice. A confirmation uses a second identity derived from it.
The JSON receipt names no note text.`

// Run executes one notes command.
func Run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || len(args) == 2 && args[1] == "--help" {
		fmt.Fprintln(out, help)
		return 0
	}
	receipt, command, err := run(ctx, args)
	if err != nil {
		failure := map[string]any{"error": api.PublicError(err)}
		if command != "" {
			failure["command_id"] = command
		}
		_ = json.NewEncoder(diagnostics).Encode(failure)
		return 1
	}
	if _, err = out.Write(receipt); err != nil {
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string) (receipt []byte, command string, err error) {
	fs := flag.NewFlagSet("notes "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	data := fs.String("data-dir", "", "private Solo data directory")
	assertion := fs.String("assertion-id", "", "the note's source.id")
	version := fs.Int("expected-version", 0, "the note's source.version")
	commandID := fs.String("command-id", "", "lowercase UUID naming this command")
	var statement string
	var acknowledge bool
	switch args[0] {
	case "confirm":
		fs.StringVar(&statement, "statement", "", "the statement you confirm")
		fs.BoolVar(&acknowledge, "acknowledge-protected-changes", false, "accept a statement that changes a negation, number, version, condition or exception")
	case "expire", "retract":
	default:
		return nil, "", domain.Invalid("notes requires confirm, expire or retract")
	}
	if err = fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *data == "" {
		return nil, "", domain.Invalid("invalid notes flags; use quipu3 notes --help")
	}
	command = *commandID
	if command == "" {
		if command, err = api.NewID(); err != nil {
			return nil, "", err
		}
	}
	var frame []string
	if args[0] == "confirm" {
		frame = admin.NotesConfirmArgs(*assertion, *version, command, statement, acknowledge)
	} else {
		frame = admin.NotesLifecycleArgs(args[0], *assertion, *version, command)
	}
	// The host's own checks, before anything is opened or contacted.
	if err = admin.ValidateNotesFrame(frame); err != nil {
		return nil, command, err
	}
	c, err := solosettings.Read(*data)
	if err != nil {
		return nil, command, err
	}
	var frames bytes.Buffer
	// When nothing serves the store this command opens it as the owner; when
	// the shared host owns it, the host does the same work over the private
	// owner channel (no fallback to opening a store another process serves).
	owner, err := cli.OpenServerOwner(ctx, c.Project(), c.Database(), false)
	switch {
	case err == nil:
		defer owner.Store.Close()
		err = admin.NotesOffline(ctx, owner, frame, &frames)
	default:
		if _, owned := store.OwnedElsewhere(err); owned && c.Mode == "shared" {
			err = admin.NotesCommand(ctx, c.Project(), c.Database(), frame, &frames)
		}
	}
	if err != nil {
		return nil, command, err
	}
	return frames.Bytes(), command, nil
}
