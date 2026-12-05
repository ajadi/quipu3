// quipu3 is the colleague Solo executable for both local stdio and one owner's
// shared project. The original Core CLI remains the implementation of local commands.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/server/device"
	"github.com/ajadi/quipu3/server/notes"
	"github.com/ajadi/quipu3/server/snapshot"
	"github.com/ajadi/quipu3/server/solohost"
	"github.com/ajadi/quipu3/server/solosettings"
)

var packageVersion = "development"

// sourceCommit is the Git commit the package recipe stamps into this build
// (tooling/solo-package, -X main.sourceCommit). Development builds report
// "unknown"; the package verifier compares it with the inventory.
var sourceCommit = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(out, "Quipu Solo\n  settings show|check|validate|apply\n  host start|stop|status|run|autostart\n  device enroll|list|label|revoke\n  notes confirm|expire|retract\n  snapshot create|verify|restore\n  connect import|config|serve|inbox\n  agent-setup --client claude|codex (--data-dir DIRECTORY | --connection FILE)\n  init | discover | write | search | get | stats | solo-serve | solo-instructions\nUse quipu3 COMMAND --help for its options.")
		return 0
	}
	switch args[0] {
	case "--version":
		if len(args) != 1 {
			fmt.Fprintln(diagnostics, "Usage: quipu3 --version")
			return 2
		}
		fmt.Fprintln(out, packageVersion)
		return 0
	case "--source-commit":
		if len(args) != 1 {
			fmt.Fprintln(diagnostics, "Usage: quipu3 --source-commit")
			return 2
		}
		if sourceCommit == "" {
			fmt.Fprintln(out, "unknown")
		} else {
			fmt.Fprintln(out, sourceCommit)
		}
		return 0
	case "connect":
		return connect(ctx, args[1:], in, out, diagnostics)
	case "agent-setup":
		return agentSetup(ctx, args[1:], out, diagnostics)
	case "solo-serve":
		// User-wide registrations bind to this installation, independently of
		// the client's current directory. Check its transport on every launch.
		if len(args) == 3 && args[1] == "--data-dir" {
			project, err := solosettings.LocalProject(args[2])
			if err != nil {
				fmt.Fprintln(diagnostics, err)
				return 1
			}
			args = []string{"solo-serve", "--project", project}
		}
		// The pinned multilingual model ships beside the executable, as for
		// the shared host; without it, or if it is altered or loosely
		// protected, local search matches words only and says so.
		if program, err := os.Executable(); err == nil && !slices.Contains(args, "--semantic-artifacts") {
			args = append(args, "--semantic-artifacts", filepath.Dir(program))
		}
		return cli.Run(ctx, args, in, out, diagnostics)
	case "host":
		if err := solohost.Command(ctx, args[1:], out); err != nil {
			// solohost supplies public, nonsecret errors.
			fmt.Fprintln(diagnostics, err)
			return 1
		}
		return 0
	case "settings":
		return solosettings.Run(ctx, args[1:], out, diagnostics, solohost.Controller{})
	case "device":
		return device.Run(ctx, args[1:], out, diagnostics)
	case "notes":
		return notes.Run(ctx, args[1:], out, diagnostics)
	case "snapshot":
		return snapshot.Run(ctx, args[1:], out, diagnostics, packageVersion, sourceCommit)
	case "init", "discover", "write", "search", "get", "stats", "solo-instructions":
		return cli.Run(ctx, args, in, out, diagnostics)
	default:
		fmt.Fprintln(diagnostics, "Unknown Quipu Solo command. Run quipu3 --help for available commands.")
		return 2
	}
}
