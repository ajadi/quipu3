package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/server/remoteconn"
)

const connectHelp = `quipu3 connect import --client codex|claude --access-file PACKAGE [--connection-file PATH] [--out-file NEW-FILE | --result NEW-INI]
quipu3 connect config --client codex|claude (--project DIRECTORY | --connection-file PATH) [--out-file NEW-FILE]
quipu3 connect serve --connection-file PATH
quipu3 connect inbox

Import prepares a protected connection. Use agent-setup --client KIND --connection PATH to register it for all projects. The optional --result INI records the imported connection path. Without --result the command prints the configuration, or writes it to a new --out-file. For legacy access packages, pass --ca-file PEM when the host uses its own certificate. --endpoint HTTPS-URL checks the address supplied by the owner.`

func connect(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" || len(args) == 2 && args[1] == "--help" {
		fmt.Fprintln(out, connectHelp)
		return 0
	}
	err := runConnect(ctx, args, in, out)
	if err == nil {
		return 0
	}
	if errors.Is(err, errConnectArgs) {
		fmt.Fprintln(diagnostics, connectHelp)
		return 2
	}
	// No raw flags, package bodies, HTTP responses or platform diagnostics.
	public := err.Error()
	if !strings.HasPrefix(public, "E_") || strings.IndexFunc(public, func(r rune) bool { return r != '_' && (r < 'A' || r > 'Z') && (r < '0' || r > '9') }) >= 0 {
		public = "E_CONNECTION"
	}
	fmt.Fprintln(diagnostics, public)
	if public == "E_PRIVATE_FILE" {
		fmt.Fprintln(diagnostics, "Save the access package in the private directory printed by quipu3 connect inbox.")
	}
	return 1
}

var errConnectArgs = errors.New("invalid connect arguments")

func runConnect(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	switch args[0] {
	case "inbox":
		if len(args) != 1 {
			return errConnectArgs
		}
		path, err := remoteconn.Inbox()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, path)
		return err
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		connection := fs.String("connection-file", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || !localPath(*connection) {
			return errConnectArgs
		}
		return remoteconn.Bridge(ctx, filepath.Clean(*connection), in, out)
	case "import", "config":
	default:
		return errConnectArgs
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kind := fs.String("client", "", "")
	connection := fs.String("connection-file", "", "")
	output := fs.String("out-file", "", "")
	var project, access, endpoint, ca, result string
	if args[0] == "config" {
		fs.StringVar(&project, "project", "", "")
	} else {
		fs.StringVar(&access, "access-file", "", "")
		fs.StringVar(&result, "result", "", "")
		fs.StringVar(&endpoint, "endpoint", "", "")
		fs.StringVar(&ca, "ca-file", "", "")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || (*kind != "codex" && *kind != "claude") {
		return errConnectArgs
	}
	for _, path := range []*string{&project, &access, connection, output, &ca, &result} {
		if *path != "" {
			if !localPath(*path) {
				return errConnectArgs
			}
			*path = filepath.Clean(*path)
		}
	}
	if args[0] == "import" {
		if access == "" || (result != "" && *output != "") {
			return errConnectArgs
		}
		var receipt *os.File
		if result != "" {
			var err error
			receipt, err = newWizardReceipt(result)
			if err != nil {
				return errors.New("E_RESULT_FILE")
			}
			defer receipt.Close()
		}
		path, err := remoteconn.ImportDevice(ctx, access, *connection, *kind, endpoint, ca)
		if err != nil {
			return err
		}
		*connection = path
		if receipt != nil {
			if _, err := fmt.Fprintf(receipt, "\uFEFF[result]\r\nstatus=prepared\r\nconnection=%s\r\n", path); err != nil || receipt.Sync() != nil {
				return errors.New("E_RESULT_FILE")
			}
			return nil
		}
	} else if (project == "") == (*connection == "") {
		return errConnectArgs
	} else if project != "" {
		if _, _, err := cli.ServerOwnerBinding(project, ""); err != nil {
			return errors.New("E_LOCAL_PROJECT_BINDING")
		}
	} else {
		config, _, err := remoteconn.Load(*connection)
		if err != nil {
			return err
		}
		if config.ClientKind != "" && config.ClientKind != *kind {
			return errors.New("E_ACCESS_TARGET_MISMATCH")
		}
	}
	exe, err := os.Executable()
	if err != nil || !localPath(exe) {
		return errors.New("E_EXECUTABLE_PATH")
	}
	commandArgs := []string{"connect", "serve", "--connection-file", *connection}
	if project != "" {
		commandArgs = []string{"solo-serve", "--project", project}
	}
	snippet, err := clientSnippet(*kind, exe, commandArgs)
	if err != nil {
		return err
	}
	if *output != "" {
		return remoteconn.WriteMetadata(*output, snippet, nil)
	}
	_, err = out.Write(snippet)
	return err
}

func localPath(s string) bool {
	return filepath.IsAbs(s) && !strings.HasPrefix(filepath.Clean(s), `\\`) && !strings.ContainsAny(s, "\x00\r\n")
}

func clientSnippet(kind, exe string, args []string) ([]byte, error) {
	type entry struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}
	if kind == "claude" {
		b, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]entry{"quipu3": {exe, args}}}, "", "  ")
		return append(b, '\n'), err
	}
	// JSON string literals and arrays here are valid TOML basic strings and
	// arrays, including quotes, backslashes, Unicode and spaces in Windows paths.
	command, err := json.Marshal(exe)
	if err != nil {
		return nil, err
	}
	argv, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("[mcp_servers.quipu3]\ncommand = %s\nargs = %s\n", command, argv)), nil
}
