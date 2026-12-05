// Package solohost runs the shared HTTPS server as the signed-in Solo user.
package solohost

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/store"
	"github.com/ajadi/quipu3/server/setup"
	"github.com/ajadi/quipu3/server/solosettings"
)

const protocol = "quipu-solo-host/v1"
const startupLimit = 2 * time.Minute
const probeLimit = 2 * time.Second

type Controller struct{}

type state struct {
	Version  string `json:"version"`
	State    string `json:"state"`
	Data     string `json:"data"`
	PID      int    `json:"pid,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Listen   string `json:"listen,omitempty"`
	FileID   string `json:"database_file_id,omitempty"`
	Core     string `json:"core_id,omitempty"`
	Project  string `json:"project_id,omitempty"`
}
type binding struct{ data, program, address string }

func bind(program, data string) (binding, error) {
	if !filepath.IsAbs(program) || !filepath.IsAbs(data) {
		return binding{}, errors.New("absolute program and data paths required")
	}
	// Uninstall may run after the data was removed. Resolve any existing
	// ancestor, retaining the original leaf binding without recreating it.
	dir := filepath.Clean(data)
	ancestor := dir
	for {
		if _, e := os.Lstat(ancestor); e == nil {
			break
		} else if !errors.Is(e, os.ErrNotExist) {
			return binding{}, e
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return binding{}, errors.New("data volume unavailable")
		}
		ancestor = parent
	}
	real, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return binding{}, err
	}
	if !samePath(ancestor, real) {
		return binding{}, errors.New("Solo data path resolves through a different directory")
	}
	info, err := os.Stat(real)
	if err != nil {
		return binding{}, err
	}
	if !info.IsDir() {
		return binding{}, errors.New("data directory required")
	}
	relative, err := filepath.Rel(ancestor, dir)
	if err != nil {
		return binding{}, err
	}
	dir = filepath.Join(real, relative)
	user, normalized, err := localIdentity(dir)
	if err != nil {
		return binding{}, err
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(protocol+"\x00"+user+"\x00"+normalized)))
	return binding{dir, filepath.Clean(program), controlAddress(key)}, nil
}

func controlFrame(data, action string) string {
	// The namespace is case-folded on Windows. The data binding itself is
	// exact, including on directories where Windows enables case sensitivity.
	return fmt.Sprintf("%s %s %x\n", protocol, action, sha256.Sum256([]byte(data)))
}

func (b binding) call(ctx context.Context, action string) (state, error) {
	request, cancel := context.WithTimeout(ctx, probeLimit)
	defer cancel()
	c, err := dialControl(request, b.address, b.program)
	if errors.Is(err, errAbsent) {
		return state{Version: protocol, State: "stopped", Data: b.data}, nil
	}
	if err != nil {
		return state{}, err
	}
	defer c.Close()
	deadline, _ := request.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return state{}, err
	}
	if _, err = io.WriteString(c, controlFrame(b.data, action)); err != nil {
		return state{}, err
	}
	var s state
	if err = json.NewDecoder(io.LimitReader(c, 8192)).Decode(&s); err != nil {
		return state{}, err
	}
	if s.Version != protocol || !samePath(s.Data, b.data) || s.PID <= 0 || (s.State != "starting" && s.State != "running" && s.State != "stopping") {
		return state{}, errors.New("unverified Solo host response")
	}
	return s, nil
}

var errAbsent = errors.New("Solo host is absent")

func (b binding) matchesSettings(s state) error {
	_, c, err := solosettings.CurrentShared(b.data)
	if err != nil {
		return err
	}
	physical, e := store.VerifiedLocalFileID(c.Database)
	if e != nil {
		return e
	}
	if physical != s.FileID || s.Endpoint != c.Endpoint || s.Listen != c.Listen || s.Core != c.CoreID || s.Project != c.ProjectID {
		return errors.New("running Solo host differs from the selected settings")
	}
	return nil
}

// Serialize a Start that is still spawning its child with an explicit Stop.
// This short-lived OS namespace reservation vanishes if the controller exits.
func (b binding) operation(ctx context.Context) (io.Closer, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := listenControl(b.address + "-operation")
		if err == nil {
			return lock, nil
		}
		if !controlBusy(err) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(75 * time.Millisecond):
		}
	}
}

// A detached process needs no durable log or inherited console. Capture only
// its bounded public startup diagnostic for the Settings operation that spawned it.
type startupDiagnostic struct{ bytes []byte }

func (d *startupDiagnostic) Write(p []byte) (int, error) {
	d.bytes = append(d.bytes, p[:min(len(p), 2048-len(d.bytes))]...)
	return len(p), nil
}

// IsRunning observes a stable state under the same gate used by Start and Stop.
// A foreign, starting or draining process cannot be recorded as "stopped".
func (Controller) IsRunning(ctx context.Context, program, data string) (bool, error) {
	b, err := bind(program, data)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	lock, err := b.operation(ctx)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	s, err := b.call(ctx, "status")
	if err != nil {
		return false, err
	}
	switch s.State {
	case "running":
		if e := b.matchesSettings(s); e != nil {
			return false, e
		}
		return true, nil
	case "stopped":
		return false, nil
	default:
		return false, fmt.Errorf("Solo host is %s", s.State)
	}
}

func (Controller) Start(ctx context.Context, program, data string) error {
	b, err := bind(program, data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	lock, err := b.operation(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := b.call(ctx, "status")
	if err != nil {
		return err
	}
	if s.State == "running" {
		return b.matchesSettings(s)
	}
	var exited <-chan error
	var diagnostic startupDiagnostic
	var approval *os.File
	var spawnedPID int
	accept := func(s state) error {
		if err := b.matchesSettings(s); err != nil {
			return err
		}
		if approval != nil && s.PID == spawnedPID {
			_, err := approval.Write([]byte{1})
			return err
		}
		return nil
	}
	if s.State == "stopped" {
		input, ack, e := os.Pipe()
		if e != nil {
			return e
		}
		approval = ack
		defer approval.Close()
		cmd := exec.Command(program, "host", "run", "--data", b.data, "--await-start")
		cmd.Stdin = input
		background(cmd)
		cmd.Stderr = &diagnostic
		err = cmd.Start()
		input.Close()
		if err != nil {
			return err
		}
		spawnedPID = cmd.Process.Pid
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		exited = done
	} else if s.State == "stopping" {
		return errors.New("Solo host is stopping; retry Start")
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for Solo HTTPS readiness: %w", ctx.Err())
		case err = <-exited:
			// A simultaneous Start can acquire the single control endpoint first.
			exited = nil
			other, e := b.call(ctx, "status")
			if e != nil {
				return e
			}
			if other.State == "running" {
				return accept(other)
			}
			if other.State != "starting" {
				return fmt.Errorf("Solo host exited before HTTPS readiness (%v): %s", err, diagnostic.bytes)
			}
		case <-tick.C:
			s, err = b.call(ctx, "status")
			if err != nil {
				return err
			}
			if s.State == "running" {
				return accept(s)
			}
			if s.State == "stopping" || (exited == nil && s.State == "stopped") {
				return errors.New("Solo host stopped before HTTPS readiness")
			}
		}
	}
}

func (Controller) Stop(ctx context.Context, program, data string) error {
	b, err := bind(program, data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	lock, err := b.operation(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	return b.stop(ctx)
}

func (b binding) detach(ctx context.Context, controller Controller) error {
	ctx, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	lock, err := b.operation(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = b.stop(ctx); err != nil {
		return err
	}
	return controller.SetAutostart(b.program, b.data, false)
}

// shutdownPoll spaces the status probes of a stopping host.
const shutdownPoll = 60 * time.Millisecond

func (b binding) stop(ctx context.Context) error { return stopHost(ctx, b.call, shutdownPoll) }

// stopHost asks the verified host to stop and polls its status until it
// reports "stopped" (an absent control endpoint is reported as stopped by
// call). In its last instant the host's control pipe closes under a probe, so
// a probe may fail with a closing/ended error instead of "stopped": that is a
// host that is going away, and polling continues. It is never success: only a
// verified "stopped" ends the wait with nil, another host taking over is an
// error, every other probe error is returned unchanged, and the caller's
// bound ends the wait with the last closing error named.
func stopHost(ctx context.Context, call func(context.Context, string) (state, error), every time.Duration) error {
	s, err := call(ctx, "stop")
	if err != nil || s.State == "stopped" {
		return err
	}
	pid := s.PID
	tick := time.NewTicker(every)
	defer tick.Stop()
	var closing error
	for {
		select {
		case <-ctx.Done():
			if closing != nil {
				return fmt.Errorf("waiting for Solo host shutdown: %w (last probe: %v)", ctx.Err(), closing)
			}
			return fmt.Errorf("waiting for Solo host shutdown: %w", ctx.Err())
		case <-tick.C:
		}
		s, err = call(ctx, "status")
		if err != nil {
			if shutdownClosing(err) {
				closing = err
				continue
			}
			return err
		}
		closing = nil
		if s.State == "stopped" {
			return nil
		}
		if s.PID != pid {
			return errors.New("another Solo host started during shutdown")
		}
	}
}

// shutdownClosing reports a probe error that means the host's control channel
// closed under the probe because the host is exiting: the connection ended
// before a reply (end of stream) or the platform's closing/ended errors.
func shutdownClosing(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || controlClosing(err)
}

type live struct {
	mu     sync.Mutex
	state  state
	cancel context.CancelFunc
}

func (l *live) set(next string, c setup.Config, fileID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state.State != "stopping" {
		l.state.State = next
		l.state.Endpoint = c.Endpoint
		l.state.Listen = c.Listen
		l.state.FileID = fileID
		l.state.Core = c.CoreID
		l.state.Project = c.ProjectID
	}
}
func (l *live) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(probeLimit))
	r := bufio.NewReaderSize(c, 128)
	cmd, err := r.ReadSlice('\n')
	if err != nil {
		return
	}
	l.mu.Lock()
	switch string(cmd) {
	case controlFrame(l.state.Data, "stop"):
		l.state.State = "stopping"
		l.cancel()
	case controlFrame(l.state.Data, "status"):
	default:
		l.mu.Unlock()
		return
	}
	reply := l.state
	l.mu.Unlock()
	_ = json.NewEncoder(c).Encode(reply)
}

type readyWriter struct {
	fileID string
	host   *live
	config setup.Config
	out    io.Writer
}

func (w readyWriter) Write(p []byte) (int, error) {
	var frame struct {
		TLS     bool
		Core    string `json:"core_id"`
		Project string `json:"project_id"`
		Host    string
		Listen  string
	}
	if err := json.Unmarshal(p, &frame); err != nil || !frame.TLS || frame.Core != w.config.CoreID || frame.Project != w.config.ProjectID || frame.Host != w.config.Host || frame.Listen != w.config.Listen {
		return 0, errors.New("unexpected HTTPS readiness receipt")
	}
	// Bind the readiness to this open period only. A legitimate offline
	// restore can have a new physical file but the same logical Core.
	current, e := store.VerifiedLocalFileID(w.config.Database)
	if e != nil {
		return 0, e
	}
	if current != w.fileID {
		return 0, errors.New("database file changed during HTTPS startup")
	}
	n, err := w.out.Write(p)
	if err == nil && n == len(p) {
		w.host.set("running", w.config, w.fileID)
	}
	return n, err
}

func run(ctx context.Context, b binding, out io.Writer, startup io.Reader) error {
	listener, err := listenControl(b.address)
	if err != nil {
		return fmt.Errorf("reserve Solo host control: %w", err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if startup != nil {
		// The controller approves this spawned instance only after it sees a
		// verified post-bind receipt. Cancellation/crash closes stdin even if
		// the child has not yet reserved its endpoint. Drain via context.
		go func() {
			var ack [1]byte
			if _, e := io.ReadFull(startup, ack[:]); e != nil || ack[0] != 1 {
				cancel()
			}
		}()
	}
	l := &live{state: state{Version: protocol, State: "starting", Data: b.data, PID: os.Getpid()}, cancel: cancel}
	var handlers sync.WaitGroup
	serving := make(chan struct{})
	go func() {
		defer close(serving)
		slots := make(chan struct{}, 8)
		for {
			c, e := listener.Accept()
			if e != nil {
				cancel()
				return
			}
			select {
			case slots <- struct{}{}:
				handlers.Add(1)
				go func() { defer handlers.Done(); defer func() { <-slots }(); l.handle(c) }()
			default:
				c.Close()
			}
		}
	}()
	defer func() { listener.Close(); <-serving; handlers.Wait() }()
	for ctx.Err() == nil {
		path, config, e := solosettings.LoadShared(ctx, b.data)
		if e != nil {
			return e
		}
		host, _, e := net.SplitHostPort(config.Host)
		if e != nil {
			return e
		}
		_, expiry, e := setup.ListenerTrust(config, net.ParseIP(host))
		if e != nil {
			return e
		}
		fileID, e := store.VerifiedLocalFileID(config.Database)
		if e != nil {
			return e
		}
		l.set("starting", config, fileID)
		period, end := context.WithDeadline(ctx, expiry)
		// setup.Serve also exposes the existing owner-only local device channel.
		// The pinned multilingual model ships beside the executable; without
		// it, or if it is altered or loosely protected, note search stays
		// exact-then-lexical and capabilities report semantic "unavailable".
		e = setup.ServeWithSemantic(period, path, filepath.Dir(b.program), readyWriter{fileID: fileID, host: l, config: config, out: out})
		expired := errors.Is(period.Err(), context.DeadlineExceeded)
		end()
		if ctx.Err() != nil {
			return nil
		}
		if !expired || e != nil && !errors.Is(e, context.DeadlineExceeded) {
			return e
		}
	}
	return nil
}

func Command(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
		_, e := fmt.Fprintln(out, "Usage: quipu3 host start|stop|status|run --data PATH\n       quipu3 host autostart --data PATH --enabled=true|false\n       quipu3 host detach --data PATH")
		return e
	}
	action := args[0]
	switch action {
	case "start", "stop", "status", "run", "autostart", "detach", "sign-in":
	default:
		return errors.New("unknown host action")
	}
	flags := flag.NewFlagSet("host "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	data := flags.String("data", "", "absolute Solo data directory")
	var awaitStart bool
	if action == "run" {
		flags.BoolVar(&awaitStart, "await-start", false, "wait for the launching controller")
	}
	var enabled bool
	if action == "autostart" {
		flags.BoolVar(&enabled, "enabled", false, "start at sign-in")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected host arguments")
	}
	program, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := bind(program, *data)
	if err != nil {
		return err
	}
	controller := Controller{}
	switch action {
	case "start":
		if err = controller.Start(ctx, program, b.data); err != nil {
			return err
		}
	case "stop":
		if err = controller.Stop(ctx, program, b.data); err != nil {
			return err
		}
	case "status":
	case "detach":
		if err = b.detach(ctx, controller); err != nil {
			return err
		}
	case "sign-in":
		opts, e := solosettings.Read(b.data)
		if e != nil {
			return e
		}
		if opts.Mode != "shared" || !opts.Autostart {
			return nil
		}
		child := exec.Command(program, "host", "start", "--data", b.data)
		background(child)
		if e = child.Start(); e != nil {
			return e
		}
		return child.Process.Release()
	case "run":
		var input io.Reader
		if awaitStart {
			stopDiagnostics := detachedHostDiagnostics()
			defer stopDiagnostics()
			input = os.Stdin
		}
		return run(ctx, b, out, input)
	case "autostart":
		explicit := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "enabled" {
				explicit = true
			}
		})
		if !explicit {
			return errors.New("autostart requires --enabled=true or --enabled=false")
		}
		if err = solosettings.SetStartAtSignIn(ctx, program, b.data, enabled, controller); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]bool{"start_at_sign_in": enabled})
	default:
		return errors.New("unknown host action")
	}
	s, err := b.call(ctx, "status")
	if err != nil {
		return err
	}
	if s.State == "running" {
		if err = b.matchesSettings(s); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(s)
}
