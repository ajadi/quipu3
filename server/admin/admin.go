package admin

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/internal/privatefile"
)

// runRemoteClient is an offline local-owner administration surface, never an
// HTTP route. The exclusive Core lease and filesystem ownership check precede
// authority. A running Core must be stopped first; requests cannot self-issue.
func Run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	if err := runRemoteClient(ctx, args, out); err != nil {
		e := api.PublicError(err)
		_ = json.NewEncoder(diagnostics).Encode(map[string]any{"error": e})
		if e.Code == "invalid_argument" {
			return 2
		}
		if e.Code == "policy_rejected" {
			return 4
		}
		return 1
	}
	return 0
}

func runRemoteClient(ctx context.Context, args []string, out io.Writer) error {
	return runRemoteClientBound(ctx, ctx, args, out, nil, nil)
}

// runRemoteClientBound runs one command; serving is the lifetime of the host
// that a background snapshot job outlives the request by, jobs its registry.
func runRemoteClientBound(ctx, serving context.Context, args []string, out io.Writer, active *cli.ServerOwner, jobs *snapshotJobs) error {
	if len(args) > 0 && (args[0] == "enroll-device" || args[0] == "list-devices" || args[0] == "revoke-device") {
		return deviceControl(ctx, args, out, active)
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "snapshot-") {
		return snapshotControl(ctx, serving, args, out, active, jobs)
	}
	if notesFrame(args) {
		return notesControl(ctx, args, out, active)
	}
	if len(args) == 0 || args[0] != "issue" && args[0] != "revoke" {
		return domain.Invalid("use remote-client issue|revoke --help")
	}
	action := args[0]
	fs := flag.NewFlagSet("remote-client "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", "", "existing server project directory")
	database := fs.String("db", "", "existing database override with matching Core identity")
	live := fs.Bool("live", false, "use the already serving local owner; never open a second Core")
	var client, actions, grant string
	var ttl time.Duration
	if action == "issue" {
		fs.StringVar(&client, "client-id", "", "separate lowercase client identity")
		fs.StringVar(&actions, "actions", "read", "explicit comma-separated actions; defaults to read")
		fs.DurationVar(&ttl, "ttl", time.Hour, "positive lifetime, at most 24h")
	} else {
		fs.StringVar(&grant, "grant-id", "", "nonsecret grant UUID to revoke")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil || fs.NArg() != 0 {
		return domain.Invalid("invalid remote-client flags; use --help")
	}
	allowed := map[string]bool{"read": true, "intake": true, "result": true, "state": true, "operations": true}
	selected := strings.Split(actions, ",")
	if action == "issue" {
		if ttl <= 0 || ttl > 24*time.Hour || client == "" || len(client) > 32 {
			return domain.Invalid("client identity and lifetime of at most 24h are required")
		}
		for i, ch := range client {
			if ch < 'a' || ch > 'z' {
				if i == 0 || ch != '-' && (ch < '0' || ch > '9') {
					return domain.Invalid("invalid client identity")
				}
			}
		}
		seen := map[string]bool{}
		for _, name := range selected {
			if !allowed[name] || seen[name] {
				return domain.Invalid("invalid or duplicate client action")
			}
			seen[name] = true
		}
		if !seen["read"] {
			return domain.Invalid("remote clients require an explicit read action")
		}
	} else if domain.ValidateID(grant) != nil {
		return domain.Invalid("a grant UUID is required")
	}
	if *live {
		if active != nil {
			return domain.Invalid("nested live management is unavailable")
		}
		clean := []string{action}
		if action == "issue" {
			clean = append(clean, "--client-id", client, "--actions", actions, "--ttl", ttl.String())
		} else {
			clean = append(clean, "--grant-id", grant)
		}
		return callLive(ctx, *project, *database, clean, out)
	}
	owner := active
	if owner == nil {
		var err error
		owner, err = cli.OpenServerOwner(ctx, *project, *database, action == "issue")
		if err != nil {
			return err
		}
		defer owner.Store.Close()
	} else if *project != "" || *database != "" {
		return domain.Invalid("live management cannot select another store")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return err
	}
	if err = owner.Store.VerifyLocalOwner(principal); err != nil {
		return err
	}
	service := owner.Service
	if action == "revoke" {
		if err = service.RevokeClientGrant(ctx, grant); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "revoked", "grant_id": grant})
	}
	// Reuse the verified private local-owner root; never accept a caller-chosen
	// secret path or overwrite an existing file. No token goes to stdout/argv.
	spec := clientgrant.Spec{ClientID: client, Project: owner.Project, Actions: selected, Expires: time.Now().UTC().Add(ttl)}
	return issueToFile(ctx, owner, spec, out)
}

func issueToFile(ctx context.Context, owner *cli.ServerOwner, spec clientgrant.Spec, out io.Writer) error {
	service := owner.Service
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return err
	}
	id, err := api.NewID()
	if err != nil {
		return err
	}
	path := filepath.Join(root, "remote-client-"+id+".token")
	file, err := privatefile.Create(path)
	if err != nil {
		return domain.NotAvailable("private client credential file could not be created")
	}
	published := false
	defer func() {
		_ = file.Close()
		if !published {
			_ = os.Remove(path)
		}
	}()
	token, err := service.IssueClientGrant(ctx, spec)
	if err != nil {
		return err
	}
	grant := strings.Split(token, ".")[1]
	if _, err = io.WriteString(file, token+"\n"); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if revokeErr := service.RevokeClientGrant(cleanup, grant); revokeErr != nil {
			return domain.NotAvailable("credential publication failed; revoke grant " + grant + " before retry")
		}
		return domain.NotAvailable("credential publication failed; grant revoked")
	}
	published = true
	receipt := map[string]any{"status": "issued", "grant_id": grant, "client_id": spec.ClientID, "project": owner.Project, "actions": spec.Actions, "expires": spec.Expires, "credential_file": path}
	if spec.Kind == clientgrant.Device {
		receipt["device_kind"] = spec.DeviceKind
	}
	return json.NewEncoder(out).Encode(receipt)
}
