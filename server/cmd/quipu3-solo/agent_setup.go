package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/remote"
	"github.com/ajadi/quipu3/server/clientsetup"
	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/solosettings"
)

const agentHelp = "Usage: quipu3 agent-setup --client claude|codex (--data-dir LOCAL-DIRECTORY | --connection IMPORTED-FILE) [--result NEW-INI]"

type agentResult struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func agentSetup(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	fs := flag.NewFlagSet("agent-setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kind := fs.String("client", "", "")
	data := fs.String("data-dir", "", "")
	connection := fs.String("connection", "", "")
	result := fs.String("result", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, agentHelp)
		return 0
	} else if err != nil || fs.NArg() != 0 || (*kind != "claude" && *kind != "codex") ||
		(*data == "") == (*connection == "") || (*data != "" && !localPath(*data)) || (*connection != "" && !localPath(*connection)) {
		fmt.Fprintln(diagnostics, agentHelp)
		return 2
	}
	var receipt *os.File
	if *result != "" {
		var err error
		receipt, err = newWizardReceipt(*result)
		if err != nil {
			fmt.Fprintln(diagnostics, "Choose a new local result file.")
			return 1
		}
	}
	r := registerAgent(ctx, *kind, *data, *connection)
	if receipt != nil {
		_, err := fmt.Fprintf(receipt, "\uFEFF[result]\r\nstatus=%s\r\ndetail=%s\r\n", r.Status, r.Detail)
		if errors.Join(err, receipt.Close()) != nil {
			fmt.Fprintln(diagnostics, "Could not save the registration result. Check the client before retrying.")
			return 1
		}
	}
	if err := json.NewEncoder(out).Encode(r); err != nil || r.Status == "error" || r.Status == "not-found" {
		return 1
	}
	return 0
}

func newWizardReceipt(path string) (*os.File, error) {
	if !localPath(path) {
		return nil, errors.New("invalid result path")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}

func registerAgent(ctx context.Context, kind, data, connection string) agentResult {
	exe, err := os.Executable()
	if err != nil || !localPath(exe) {
		return agentResult{"error", "Could not resolve the installed Quipu program."}
	}
	var args []string
	var guide string
	if data != "" {
		data = filepath.Clean(data)
		project, err := solosettings.LocalProject(data)
		if err != nil {
			return agentResult{"error", "Verify the data folder and select This computer only in Settings. Shared mode requires imported device access."}
		}
		var text bytes.Buffer
		if cli.Run(ctx, []string{"solo-instructions", "--project", project}, nil, &text, io.Discard) != 0 || text.Len() == 0 {
			return agentResult{"error", "Could not generate Solo instructions for the installed project."}
		}
		args = []string{"solo-serve", "--data-dir", data}
		guide = text.String()
	} else {
		connection = filepath.Clean(connection)
		c, _, err := remoteconn.Load(connection)
		if err != nil || c.ClientKind != kind || domain.ValidateID(c.ProjectID) != nil {
			return agentResult{"error", "Import a valid access file issued for this client under this Windows user."}
		}
		args = []string{"connect", "serve", "--connection-file", connection}
		guide = sharedAgentGuide(c.ProjectID, kind)
	}
	status, err := clientsetup.SoloRegister(kind, exe, args, guide)
	if err != nil {
		return agentResult{"error", registrationError(err)}
	}
	switch status {
	case "connected":
		return agentResult{status, "The client reported a working Quipu MCP connection. Solo instructions are installed. Start a new session to load them."}
	case "prepared":
		return agentResult{status, "User-wide registration and Solo instructions are in place. Start a new client session and check the quipu3 MCP connection."}
	case "not-found":
		return agentResult{status, "Client executable not found. Install the client or put its native executable on PATH, then retry in Settings."}
	default:
		return agentResult{"error", "Could not confirm the client registration."}
	}
}

func registrationError(err error) string {
	switch code := clientsetup.Code(err); code {
	case "E_SOLO_ENTRY_CONFLICT":
		return "An existing quipu3 entry has different settings. Review it in the client before retrying."
	case "E_SOLO_GUIDE_CONFLICT":
		return "The Quipu instruction block conflicts with existing user instructions. Review the file before retrying."
	case "E_SOLO_CONFIG_CHANGED", "E_SOLO_GUIDE_CHANGED", "E_SOLO_PROFILE_CHANGED":
		return "The client profile changed during registration. Close other profile editors and retry the same connection in Settings."
	case "E_SOLO_PENDING_RETRY":
		return "An earlier registration is incomplete. Retry the same client and original data folder or imported connection first."
	case "E_SOLO_RECOVERY_BACKUP":
		return "A profile file changed during replacement. Review the recovery files under .quipu-solo-setup in the client's instruction folder before retrying."
	default:
		return "Registration could not be completed. Review the user profile and retry in Settings (" + code + ")."
	}
}

// sharedAgentGuide is the installed guide of a shared device. Its one source
// is remote.SharedAgentGuide, which the shared host also serves as the skill
// of the grant's client kind (Skills over MCP).
func sharedAgentGuide(project, kind string) string {
	return remote.SharedAgentGuide(project, kind)
}
