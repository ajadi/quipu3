//go:build windows

// Package winservice hosts the existing server in the Windows SCM lifecycle.
// It does not install a service, change its account or transfer store ownership.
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/remote"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// Run is called only by SCM. A console invocation must fail closed.
func Run(args []string) error {
	if len(args) != 3 || len(args[0]) > 80 || !strings.HasPrefix(args[0], "QuipuSolo") || domain.ValidateID(args[1]) != nil || !filepath.IsAbs(args[2]) {
		return errors.New("E_SERVICE_ARGUMENT")
	}
	for _, r := range args[0] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", r) {
			return errors.New("E_SERVICE_ARGUMENT")
		}
	}
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return errors.New("E_SERVICE_CONTEXT")
	}
	var plan Plan
	return svc.Run(args[0], &handler{
		serve: func(ctx context.Context, out io.Writer) error { return servePlan(ctx, plan, out) },
		validate: func() error {
			if e := verifyVirtualServiceIdentity(args[0]); e != nil {
				return e
			}
			var e error
			plan, e = ReadPlan(filepath.Clean(args[2]))
			if e != nil || plan.ServiceName != args[0] || plan.InstallID != args[1] {
				return serviceError("E_SERVICE_PLAN")
			}
			return nil
		},
		startTimeout: 20 * time.Second, stopTimeout: 10 * time.Second,
	})
}

// This clean-install target must never initialize/open a store as SYSTEM or
// borrow a logged-on user's token. Windows supplies the virtual-account token.
func verifyVirtualServiceIdentity(name string) error {
	expected, _, _, err := windows.LookupSID("", `NT SERVICE\`+name)
	if err != nil {
		return errors.New("E_SERVICE_ACCOUNT")
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.Equals(expected) {
		return errors.New("E_SERVICE_ACCOUNT")
	}
	profile, err := token.GetUserProfileDirectory()
	if err != nil {
		return errors.New("E_SERVICE_PROFILE")
	}
	home, err := os.UserHomeDir()
	if err != nil || !strings.EqualFold(filepath.Clean(home), filepath.Clean(profile)) {
		return errors.New("E_SERVICE_PROFILE")
	}
	// This explicit service composition uses the authenticated named pipe;
	// the unchanged same-owner AF_UNIX control transport is not opened here.
	return nil
}

type handler struct {
	serve                     func(context.Context, io.Writer) error
	validate                  func() error
	startTimeout, stopTimeout time.Duration
}

func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, updates chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan struct{}, 1), make(chan error, 1)
	status := svc.Status{State: svc.StartPending, WaitHint: uint32(h.startTimeout / time.Millisecond)}
	updates <- status
	if h.validate != nil {
		if err := h.validate(); err != nil {
			return true, serviceStageCode(err, 1005)
		}
	}
	go func() { done <- h.serve(ctx, &readyWriter{ready: ready}) }()
	startTimer := time.NewTimer(h.startTimeout)
	defer startTimer.Stop()
	var stopTimer *time.Timer
	var stop <-chan time.Time
	defer func() {
		if stopTimer != nil {
			stopTimer.Stop()
		}
	}()
	stopping := false
	var failure uint32
	stopNow := func() {
		if stopping {
			return
		}
		stopping = true
		cancel()
		status = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: uint32(h.stopTimeout / time.Millisecond)}
		updates <- status
		stopTimer = time.NewTimer(h.stopTimeout)
		stop = stopTimer.C
	}
	for {
		select {
		case <-ready:
			if stopping {
				continue
			}
			startTimer.Stop()
			status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			updates <- status
		case err := <-done:
			if failure != 0 {
				return true, failure
			}
			if err != nil {
				return true, serviceStageCode(err, 1001)
			}
			if !stopping {
				return true, 1002
			}
			return false, 0
		case request, ok := <-requests:
			if !ok {
				requests = nil
				stopNow()
				continue
			}
			switch request.Cmd {
			case svc.Interrogate:
				updates <- status
			case svc.Stop, svc.Shutdown:
				stopNow()
			}
		case <-startTimer.C:
			failure = 1003
			stopNow()
		case <-stop:
			return true, 1004
		}
	}
}

// SCM persists only a safe stage code, never raw store errors or credentials.
func serviceStageCode(e error, fallback uint32) uint32 {
	switch safeResultCode(e) {
	case "E_SERVICE_ACCOUNT":
		return 1005
	case "E_SERVICE_PROFILE":
		return 1006
	case "E_SERVICE_PLAN":
		return 1010
	case "E_SERVICE_INITIALIZE":
		return 1011
	case "E_SERVICE_BOOTSTRAP", "E_SERVICE_BOOTSTRAP_BINDING", "E_SERVICE_BOOTSTRAP_CLOSE":
		return 1012
	case "E_OPERATOR_LISTEN":
		return 1013
	case "E_SERVICE_PUBLIC_BINDING":
		return 1014
	}
	return fallback
}

// The server emits this single JSON receipt only after TLS setup, owner control
// and net.Listen succeed. Do not claim RUNNING merely on process creation.
type readyWriter struct {
	mu       sync.Mutex
	buffer   []byte
	complete bool
	ready    chan<- struct{}
}

func (w *readyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.complete {
		return len(p), nil
	}
	if len(w.buffer)+len(p) > 8192 {
		return 0, errors.New("E_SERVICE_READY_BOUND")
	}
	w.buffer = append(w.buffer, p...)
	if !bytes.Contains(w.buffer, []byte{'\n'}) {
		return len(p), nil
	}
	var receipt struct {
		Version string `json:"version"`
		Listen  string `json:"listen"`
		Host    string `json:"host"`
		Project string `json:"project_id"`
		Core    string `json:"core_id"`
		TLS     bool   `json:"tls"`
	}
	decoder := json.NewDecoder(bytes.NewReader(w.buffer))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF || receipt.Version != remote.Version || !receipt.TLS ||
		domain.ValidateID(receipt.Core) != nil || domain.ValidateID(receipt.Project) != nil {
		return 0, errors.New("E_SERVICE_READY_SCHEMA")
	}
	for _, address := range []string{receipt.Listen, receipt.Host} {
		_, port, err := net.SplitHostPort(address)
		n, parseErr := strconv.Atoi(port)
		if err != nil || parseErr != nil || n < 1 || n > 65535 {
			return 0, errors.New("E_SERVICE_READY_ADDRESS")
		}
	}
	w.complete, w.buffer = true, nil
	w.ready <- struct{}{}
	return len(p), nil
}
