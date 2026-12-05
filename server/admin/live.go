package admin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
)

const controlVersion = "server-owner-control/v1"
const controlLimit = 16384

type controlRequest struct {
	Version string   `json:"version"`
	Core    string   `json:"core_id"`
	Project string   `json:"project"`
	Args    []string `json:"args"`
}

type controlReply struct {
	Version string          `json:"version"`
	Core    string          `json:"core_id"`
	Project string          `json:"project"`
	Receipt json.RawMessage `json:"receipt,omitempty"`
	Code    string          `json:"code,omitempty"`
}

func readControl(r io.Reader, value any) error {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 1024), controlLimit)
	if !s.Scan() || domain.DecodeExactJSON(s.Bytes(), value, controlLimit) != nil {
		return domain.Invalid("invalid local owner frame")
	}
	return nil
}

// Listen serves metadata-only commands over the proven private owner channel.
// Raw credentials are written by the existing admitted operation to a new private
// owner file; they never traverse this channel. Unknown outcomes are not retried.
func Listen(serving context.Context, owner *cli.ServerOwner) (io.Closer, error) {
	jobs := new(snapshotJobs)
	channel, err := cli.ListenServerOwner(serving, owner, func(ctx context.Context, rw io.ReadWriter) {
		var req controlRequest
		reply := controlReply{Version: controlVersion, Core: owner.Store.Identity(), Project: owner.Project}
		var receipt bytes.Buffer
		err := readControl(rw, &req)
		if err == nil && (req.Version != controlVersion || req.Core != reply.Core || req.Project != reply.Project || len(req.Args) > 8) {
			err = domain.Invalid("local owner binding does not match")
		}
		if err == nil {
			err = runRemoteClientBound(ctx, serving, req.Args, &receipt, owner, jobs)
		}
		if err != nil {
			reply.Code = api.PublicError(err).Code
		} else if receipt.Len() == 0 || receipt.Len() > controlLimit/2 || !json.Valid(receipt.Bytes()) {
			reply.Code = "not_available"
		} else {
			reply.Receipt = receipt.Bytes()
		}
		_ = json.NewEncoder(rw).Encode(reply)
	})
	if err != nil {
		return nil, err
	}
	return &listenCloser{Closer: channel, jobs: jobs}, nil
}

// listenCloser also ends a running snapshot job, so that the store it copies
// is not closed under it.
type listenCloser struct {
	io.Closer
	jobs *snapshotJobs
}

func (c *listenCloser) Close() error {
	c.jobs.stop()
	return c.Closer.Close()
}

func callLive(ctx context.Context, project, database string, args []string, out io.Writer) error {
	core, scope, err := cli.ServerOwnerBinding(project, database)
	if err != nil {
		return err
	}
	request, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := cli.DialServerOwner(request, core)
	if err != nil {
		return err // No request was sent; do not fall back to opening the live DB.
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return domain.NotAvailable("local owner connection is unavailable")
	}
	if err = json.NewEncoder(conn).Encode(controlRequest{Version: controlVersion, Core: core, Project: scope, Args: args}); err != nil {
		return domain.NotAvailable("local owner outcome is unknown; do not automatically retry")
	}
	var reply controlReply
	if readControl(conn, &reply) != nil || reply.Version != controlVersion || reply.Core != core || reply.Project != scope {
		return domain.NotAvailable("local owner outcome is unknown; do not automatically retry")
	}
	if reply.Code != "" {
		switch reply.Code {
		case "invalid_argument", "policy_rejected", "not_available", "conflict", "not_found":
			return domain.Fail(reply.Code, "local owner request refused")
		default:
			return domain.NotAvailable("local owner request failed")
		}
	}
	if len(reply.Receipt) == 0 || !json.Valid(reply.Receipt) {
		return domain.NotAvailable("local owner receipt is unavailable; outcome unknown")
	}
	_, err = out.Write(append(reply.Receipt, '\n'))
	return err
}
