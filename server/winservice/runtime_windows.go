//go:build windows

package winservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/setup"
)

// ReadPlan accepts only the fixed bootstrap path in an administrator-protected
// installation. A user-writable executable/config is never a service input.
func ReadPlan(path string) (Plan, error) {
	var p Plan
	if filepath.Base(path) != "service-install.json" {
		return p, planError()
	}
	b, e := readSystemFile(path, 16384)
	if e != nil {
		return p, e
	}
	if domain.DecodeExactJSON(b, &p, 16384) != nil || p.Validate() != nil || !strings.EqualFold(path, p.ConfigPath()) {
		return Plan{}, planError()
	}
	held, e := openCheckedPath(p.Executable(), false, true, "", "")
	if e != nil {
		return Plan{}, e
	}
	defer held.Close()
	if sum, e := hashHeld(held.File()); e != nil || sum != p.ServerSHA {
		return Plan{}, serviceError("E_SERVICE_BINARY")
	}
	return p, nil
}

func servePlan(ctx context.Context, p Plan, out io.Writer) error {
	if p.Validate() != nil {
		return planError()
	}
	sid, e := tokenSID()
	if e != nil || sid != p.ServiceSID {
		return serviceError("E_SERVICE_ACCOUNT")
	}
	data, e := openCheckedPath(p.Data, true, false, p.ServiceSID, "")
	if e != nil {
		return e
	}
	defer data.Close()
	return serveServicePeriods(ctx, p, out, listenOperator)
}

type operatorEndpoint func(context.Context, Plan, func(context.Context, OperatorRequest) OperatorReply) (io.Closer, error)

func serveServicePeriods(ctx context.Context, p Plan, out io.Writer, listen operatorEndpoint) error {
	for {
		reload, err := serveCertificatePeriod(ctx, p, out, listen)
		if err != nil || !reload || ctx.Err() != nil {
			return err
		}
	}
}

// At certificate expiry the old listener drains and releases its Core lease
// before acquiring it again with the next certificate. SCM keeps its process.
func serveCertificatePeriod(ctx context.Context, p Plan, out io.Writer, listen operatorEndpoint) (bool, error) {
	// The existing initializer owns its exact marker, schema, TLS and Core
	// initialization. No database/principal migration or service-owner bypass.
	path, c, e := setup.CreateListenerAddress(ctx, p.Data, p.ListenIP, p.TLSIP, p.Port)
	if e != nil {
		return false, serviceError("E_SERVICE_INITIALIZE")
	}
	if e = bootstrapServiceOwner(ctx, p, c); e != nil {
		return false, e
	}
	operations := filepath.Join(p.Data, "access-operations")
	if e = store.EnsureLocalPrivateDir(operations); e != nil {
		return false, serviceError("E_ACCESS_DIRECTORY")
	}
	public, _ := json.Marshal(map[string]string{"schema": "quipu-service-public/v1", "install_id": p.InstallID, "endpoint": c.Endpoint, "core_id": c.CoreID, "project_id": c.ProjectID})
	if e = publishServiceImmutable(filepath.Join(p.HandoffRoot(), "connection.json"), public, p.OperatorSID); e != nil {
		return false, e
	}
	host, _, e := net.SplitHostPort(c.Host)
	if e != nil {
		return false, serviceError("E_SERVICE_CERTIFICATE")
	}
	ip := net.ParseIP(host)
	trust, expiry, e := setup.ListenerTrust(c, ip)
	if e != nil {
		return false, serviceError("E_SERVICE_CERTIFICATE")
	}
	publicPath := filepath.Join(p.HandoffRoot(), "certificate.pem")
	if e = publishServiceTrust(publicPath, trust, ip, p.OperatorSID); e != nil {
		return false, e
	}
	// Access exports contain both public pins. The listener uses its one
	// active leaf from the separate immutable, owner-private configuration.
	c.Certificate = publicPath
	period, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	serving, stop := context.WithCancelCause(period)
	defer stop(nil)
	e = setup.ServeWithOwnerControl(serving, path, out, func(ctx context.Context, owner *cli.ServerOwner) (io.Closer, error) {
		a := &operatorAccess{plan: p, config: c, owner: owner, operations: operations}
		channel, err := listen(ctx, p, a.Handle)
		if err != nil {
			return nil, err
		}
		return a.finishOlderNotes(ctx, channel, stop), nil
	})
	if cause := context.Cause(serving); cause != nil && period.Err() == nil {
		return false, cause
	}
	if ctx.Err() == nil && errors.Is(period.Err(), context.DeadlineExceeded) && (e == nil || errors.Is(e, context.DeadlineExceeded)) {
		return true, nil
	}
	return false, e
}

func publishServiceTrust(path string, trust []byte, ip net.IP, operator string) error {
	sid, e := tokenSID()
	if e != nil {
		return e
	}
	if _, e = os.Lstat(path); os.IsNotExist(e) {
		return newServiceFile(path, trust, operator)
	}
	prior, e := readHandoffFile(path, sid, operator, 65536)
	if e != nil {
		return serviceError("E_SERVICE_PUBLIC_BINDING")
	}
	if bytes.Equal(prior, trust) {
		return nil
	}
	if !setup.PriorListenerTrust(prior, trust, ip) {
		return serviceError("E_SERVICE_PUBLIC_BINDING")
	}
	id, e := newUUID()
	if e != nil {
		return e
	}
	staged := filepath.Join(filepath.Dir(path), ".QuipuSolo-trust-"+id+".pending")
	if e = newServiceFile(staged, trust, operator); e != nil {
		return e
	}
	return renameServiceSibling(staged, path, false, false, sid, operator, true)
}

// Fresh service stores use the existing WritePolicy-admitted owner bootstrap.
// The immutable completion prevents a restart from silently renewing/regranting
// authority after an operator later changes the project policy.
func bootstrapServiceOwner(ctx context.Context, p Plan, c setup.Config) error {
	b, _ := json.Marshal(map[string]string{"schema": "quipu-service-owner-bootstrap/v1", "install_id": p.InstallID, "core_id": c.CoreID, "project_id": c.ProjectID})
	intent, complete := filepath.Join(p.Data, "service-bootstrap-intent.json"), filepath.Join(p.Data, "service-bootstrap-complete.json")
	check := func(path string) (bool, error) {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			return false, nil
		} else if e != nil {
			return false, serviceError("E_SERVICE_BOOTSTRAP")
		}
		h, e := openCheckedPath(path, false, false, p.ServiceSID, "")
		if e != nil {
			return false, e
		}
		defer h.Close()
		prior, e := readHeld(h.File(), 4096)
		if e != nil || digestService(prior) != digestService(b) {
			return false, serviceError("E_SERVICE_BOOTSTRAP_BINDING")
		}
		return true, nil
	}
	done, e := check(complete)
	if e != nil {
		return e
	}
	began, e := check(intent)
	if e != nil {
		return e
	}
	if done {
		if !began {
			return serviceError("E_SERVICE_BOOTSTRAP_BINDING")
		}
		return nil
	}
	if !began {
		if e = newServiceFile(intent, b, ""); e != nil {
			return e
		}
	}
	owner, e := cli.OpenServerOwner(ctx, c.Project, c.Database, true)
	if e != nil {
		return serviceError("E_SERVICE_BOOTSTRAP")
	}
	if e = owner.Store.Close(); e != nil {
		return serviceError("E_SERVICE_BOOTSTRAP_CLOSE")
	}
	return newServiceFile(complete, b, "")
}

func publishServiceImmutable(path string, b []byte, operator string) error {
	sid, e := tokenSID()
	if e != nil {
		return e
	}
	if _, e = os.Lstat(path); e == nil {
		prior, e := readHandoffFile(path, sid, operator, 65536)
		if e != nil || digestService(prior) != digestService(b) {
			return serviceError("E_SERVICE_PUBLIC_BINDING")
		}
		return nil
	} else if !os.IsNotExist(e) {
		return serviceError("E_SERVICE_PUBLIC_BINDING")
	}
	parent, e := openCheckedPath(filepath.Dir(path), true, false, sid, operator)
	if e != nil {
		return e
	}
	defer parent.Close()
	return newServiceFile(path, b, operator)
}
