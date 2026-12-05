// quipu3-server is a separate, explicitly built server product. It is not
// imported by or bundled into the accepted local Solo executable.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/server/admin"
	"github.com/ajadi/quipu3/server/setup"
	"github.com/ajadi/quipu3/server/winservice"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "quipu3-server serve|client issue|client revoke; use --help on the selected command")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "service":
		if err := winservice.Run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "E_SERVICE_START")
			os.Exit(1)
		}
	case "setup":
		os.Exit(setup.Run(ctx, os.Stdin, os.Stdout, os.Stderr))
	case "access":
		if err := setup.ExportLiveAccess(ctx, os.Args[2:], os.Stdout); err != nil {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"error": api.PublicError(err)})
			os.Exit(1)
		}
	case "serve-config":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "serve-config requires one setup file path")
			os.Exit(2)
		}
		if err := setup.Serve(ctx, os.Args[2], os.Stdout); err != nil {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"error": api.PublicError(err)})
			os.Exit(1)
		}
	case "serve":
		if err := cli.RunReportedNotesServerWithOwner(ctx, os.Args[2:], os.Stdout, admin.Listen); err != nil {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"error": api.PublicError(err)})
			os.Exit(1)
		}
	case "client":
		os.Exit(admin.Run(ctx, os.Args[2:], os.Stdout, os.Stderr))
	default:
		fmt.Fprintln(os.Stderr, "unsupported server command")
		os.Exit(2)
	}
}
