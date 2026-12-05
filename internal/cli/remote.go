package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/notesemantic"
	"github.com/ajadi/quipu3/internal/remote"
	"github.com/ajadi/quipu3/internal/store"
)

type remoteOptions struct {
	project, database, listen, host, origin, certificate, key string
	semantic                                                  string
	insecure, auditEvaluation                                 bool
}

// These options describe trusted server composition. No caller identity or
// credential is accepted on the command line; every request supplies a grant.
func parseRemoteOptions(args []string, out io.Writer) (remoteOptions, bool, error) {
	var o remoteOptions
	fs := flag.NewFlagSet("remote-serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.project, "project", "", "existing bound project directory")
	fs.StringVar(&o.database, "db", "", "existing database override; Core identity must match")
	fs.StringVar(&o.listen, "listen", "127.0.0.1:8765", "numeric IP:port listener")
	fs.StringVar(&o.host, "host", "", "required exact allowed HTTP Host, including port when applicable")
	fs.StringVar(&o.origin, "origin", "", "exact allowed browser Origin; empty rejects browser origins")
	fs.StringVar(&o.certificate, "tls-cert", "", "TLS certificate PEM file")
	fs.StringVar(&o.key, "tls-key", "", "TLS private key PEM file")
	fs.BoolVar(&o.insecure, "insecure-loopback", false, "explicit plaintext mode, numeric loopback listener only")
	fs.StringVar(&o.semantic, "semantic-artifacts", "", "absolute directory holding the pinned .local/ multilingual model and ONNX Runtime files; adds semantic note search, otherwise exact and lexical only")
	fs.BoolVar(&o.auditEvaluation, "knowledge-audit-evaluation", false, "enable audit only in an explicitly selected disposable database on loopback")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return o, true, nil
	} else if err != nil || fs.NArg() != 0 {
		return o, false, domain.Invalid("invalid remote-serve flags; use --help")
	}
	if o.semantic != "" && (!filepath.IsAbs(o.semantic) || filepath.Clean(o.semantic) != o.semantic || strings.ContainsAny(o.semantic, "\x00\r\n")) {
		return o, false, domain.Invalid("--semantic-artifacts requires a clean absolute directory")
	}
	address, port, err := net.SplitHostPort(o.listen)
	ip := net.ParseIP(address)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || ip == nil || portErr != nil || portNumber < 0 || portNumber > 65535 {
		return o, false, domain.Invalid("remote listener requires a numeric IP and bounded port")
	}
	if o.insecure {
		if !ip.IsLoopback() || o.certificate != "" || o.key != "" {
			return o, false, domain.Invalid("plaintext remote mode requires a loopback listener and no TLS flags")
		}
	} else if o.certificate == "" || o.key == "" {
		return o, false, domain.Invalid("remote server requires --tls-cert and --tls-key, or explicit --insecure-loopback")
	}
	// Parse the authority without permitting userinfo, URL paths or query data.
	hostURL, err := url.Parse("https://" + o.host)
	if err != nil || o.host == "" || strings.ContainsAny(o.host, "/\\ \t\r\n?#") || hostURL.Host != o.host || hostURL.User != nil || hostURL.Hostname() == "" {
		return o, false, domain.Invalid("an exact remote HTTP Host is required")
	}
	if o.origin != "" {
		origin, err := url.Parse(o.origin)
		if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || strings.ContainsAny(o.origin, " \t\r\n") || origin.Scheme != "https" && !(o.insecure && origin.Scheme == "http" && net.ParseIP(origin.Hostname()).IsLoopback()) {
			return o, false, domain.Invalid("remote Origin must be an exact HTTPS origin or explicit loopback HTTP origin")
		}
	}
	return o, false, nil
}

func runRemoteServe(ctx context.Context, args []string, out io.Writer) error {
	return runRemoteServeProfile(ctx, args, out, false)
}

// RunReportedNotesServer is the explicit composition used by the separate
// quipu3-server binary; no flag enables it in the accepted Solo CLI.
func RunReportedNotesServer(ctx context.Context, args []string, out io.Writer) error {
	return runRemoteServeProfile(ctx, args, out, true)
}

// RunReportedNotesServerWithOwner composes local management only in the separate
// server target. The callback shares the serving Store; it must not open a second
// Core. No remote route or Solo flag can select this callback.
func RunReportedNotesServerWithOwner(ctx context.Context, args []string, out io.Writer, ready func(context.Context, *ServerOwner) (io.Closer, error)) error {
	return runRemoteServeProfile(ctx, args, out, true, ready)
}

// ReportNotesSemanticStartup writes an operator diagnostic to the normal logs,
// separately from readiness and MCP stdout. It never prints paths or content.
func reportNotesSemanticStartup(ctx context.Context, index *notesemantic.Index) {
	d, ok := index.WaitStartup(ctx)
	if !ok {
		return
	}
	line := fmt.Sprintf("reported-note semantic search: status=%s mode=%s degraded=%t indexed_notes=%d", d.Status, d.Mode, d.Degraded, d.IndexedNotes)
	if d.Reason != "" {
		line += " reason=" + d.Reason
	}
	if d.Reason == notesemantic.ReasonSnapshotStorage {
		line += " (ensure the process has enough private temporary space for the pinned model)"
	}
	log.Print(line)
}

func runRemoteServeProfile(ctx context.Context, args []string, out io.Writer, notes bool, ready ...func(context.Context, *ServerOwner) (io.Closer, error)) error {
	o, help, err := parseRemoteOptions(args, out)
	if err != nil || help {
		return err
	}
	if o.auditEvaluation {
		listenIP, _, _ := net.SplitHostPort(o.listen)
		if !notes || !net.ParseIP(listenIP).IsLoopback() || !filepath.IsAbs(o.database) {
			return domain.Invalid("--knowledge-audit-evaluation requires a loopback reported-notes server and explicit absolute --db")
		}
	}
	var tlsConfig *tls.Config
	if !o.insecure {
		certificate, err := tls.LoadX509KeyPair(o.certificate, o.key)
		if err != nil {
			return domain.Invalid("remote TLS certificate and private key could not be loaded")
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	}
	loc, err := resolve(o.project, "project", o.database, false)
	if err != nil {
		return err
	}
	if loc.connection.Mode != "local" {
		return domain.NotAvailable("remote-serve requires an existing local project Core")
	}
	db, err := store.OpenLocalOwnedForBinding(ctx, loc.dbPath, loc.connection.CoreID, loc.scope.ProjectID)
	if errors.Is(err, store.ErrProjectNotRegistered) {
		return domain.Fail("not_initialized", "project identity is not registered in the selected Core; run init")
	}
	if err != nil {
		return err
	}
	defer db.Close()
	if loc.connection.CoreID != db.Identity() {
		return domain.Invalid("project configuration does not match the selected Core identity")
	}
	if _, err = api.New(db, nil).Discover(ctx, api.DiscoveryRequest{CoreID: loc.connection.CoreID, ProjectID: loc.scope.ProjectID}); err != nil {
		return err
	}
	config := remote.Config{Project: "project:" + loc.scope.ProjectID, Host: o.host, Origin: o.origin, AllowInsecureLoopback: o.insecure, ReportedNotes: notes, KnowledgeAuditEvaluation: o.auditEvaluation}
	var semanticIndex *notesemantic.Index
	if o.semantic != "" {
		if !notes {
			return domain.Invalid("--semantic-artifacts applies only to the reported-notes server")
		}
		// Absent or wrong artifacts leave the index "unavailable"; the server
		// still starts and note search stays exact-then-lexical.
		index, err := StartNotesSemantic(ctx, db, config.Project, o.semantic)
		if err != nil {
			return err
		}
		defer index.Close()
		config.NotesSemantic, semanticIndex = index, index
	}
	handler, err := remote.New(db, nil, config)
	if err != nil {
		return err
	}
	if len(ready) > 0 {
		if !notes || len(ready) != 1 || ready[0] == nil {
			return domain.Invalid("invalid local server composition")
		}
		principal, err := store.LocalPrincipal()
		if err != nil {
			return err
		}
		service, err := api.NewAuthorized(db, localOwner{principal: principal, store: db}, nil)
		if err != nil {
			return err
		}
		control, err := ready[0](ctx, &ServerOwner{Store: db, Service: service, Project: "project:" + loc.scope.ProjectID})
		if err != nil {
			return err
		}
		if control == nil {
			return domain.NotAvailable("local server control is unavailable")
		}
		defer control.Close()
	}
	// A generic TCP wildcard may open a dual-stack socket even when the user
	// selected only 0.0.0.0 or only ::. Preserve the explicit numeric family.
	address, _, _ := net.SplitHostPort(o.listen) // validated by parseRemoteOptions
	network := "tcp6"
	if net.ParseIP(address).To4() != nil {
		network = "tcp4"
	}
	listener, err := net.Listen(network, o.listen)
	if err != nil {
		return domain.NotAvailable("remote listener could not be opened")
	}
	defer listener.Close()
	if o.insecure {
		address := listener.Addr().(*net.TCPAddr)
		if !address.IP.IsLoopback() {
			return domain.Invalid("plaintext remote listener is not loopback")
		}
	} else {
		listener = tls.NewListener(listener, tlsConfig)
	}
	if err = json.NewEncoder(out).Encode(map[string]any{"version": remote.Version, "listen": listener.Addr().String(), "host": o.host, "project_id": loc.scope.ProjectID, "core_id": db.Identity(), "tls": !o.insecure}); err != nil {
		return err
	}
	if notes {
		go reportNotesSemanticStartup(ctx, semanticIndex)
	}
	return serveRemote(ctx, listener, handler)
}

func serveRemote(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 12 * time.Second, WriteTimeout: 12 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	defer server.Close()
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	select {
	case err := <-finished:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return domain.NotAvailable("remote HTTP server stopped")
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
		<-finished
		return nil
	}
}
