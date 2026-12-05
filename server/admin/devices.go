package admin

import (
	"context"
	"encoding/json"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"io"
)

// DeviceCommand crosses the existing private live-owner channel. Secrets stay
// off the wire; enrollment returns only the location of its private token file.
func DeviceCommand(ctx context.Context, project, database string, args []string, out io.Writer) error {
	return callLive(ctx, project, database, args, out)
}

func deviceControl(ctx context.Context, args []string, out io.Writer, owner *cli.ServerOwner) error {
	if owner == nil {
		return domain.Invalid("device management requires the running project owner")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return err
	}
	if err = owner.Store.VerifyLocalOwner(principal); err != nil {
		return err
	}
	switch {
	case args[0] == "enroll-device" && len(args) == 3:
		return issueToFile(ctx, owner, clientgrant.Spec{Kind: clientgrant.Device, DeviceKind: args[2], ClientID: args[1], Project: owner.Project, Actions: []string{"read", "intake"}, Expires: clientgrant.DeviceExpiry()}, out)
	case args[0] == "list-devices" && len(args) == 2:
		rows, err := owner.Service.ListDevices(ctx, owner.Project, args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(rows)
	case args[0] == "revoke-device" && len(args) == 2:
		if err := owner.Service.RevokeDevice(ctx, owner.Project, args[1]); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"status": "revoked", "grant_id": args[1]})
	default:
		return domain.Invalid("invalid device command")
	}
}
