package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
	"github.com/ajadi/quipu3/internal/store"
)

// soloServeBinding is the trusted Solo binding of the packaged stdio server:
// constant, so sessions survive reconnects (TASK-144, 144a).
const soloServeBinding = "solo-serve:stdio"

// soloStateIdleBound bounds how long admitted intake may wait for the State
// worker once it has caught up; it is a latency promise, not a cost tuned to
// one machine (the worker's wait starts from the measured step cost).
const soloStateIdleBound = time.Second

// Tests may gate the real worker to exercise a pending State tail over MCP.
var soloServeStateWorker = api.RunStateWorker

// localOwner authenticates the packaged stdio server as the local OS owner.
// The principal is fixed at startup from the process identity; owner
// authority is re-proved from the file system and the owner lease on every
// owner-only request, so a store renamed or opened up after startup stops
// being served as owned.
type localOwner struct {
	principal string
	store     *store.Store
}

func (o localOwner) Principal(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return o.principal, nil
}

func (o localOwner) Owner(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return o.store.VerifyLocalOwner(o.principal) == nil, nil
}

// runSoloServe serves the authorized MCP tools, including quipu_operations,
// over stdio for the local OS owner of an initialized project Core. The
// first process on a Core owns it and serves its client directly; a later
// one attaches to the owning process over the local channel (TASK-146,
// 146a) and takes the Core over when that process stops.
func runSoloServe(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	fs := flag.NewFlagSet("solo-serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", "", "project directory")
	dbPath := fs.String("db", "", "explicit database file")
	semantic := fs.String("semantic-artifacts", "", "absolute directory holding the pinned .local/ multilingual E5 and ONNX Runtime files; adds search by meaning to quipu_search, otherwise words only")
	auditEvaluation := fs.Bool("knowledge-audit-evaluation", false, "enable audit only in an explicitly selected disposable database")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil {
		return domain.Invalid("invalid command flags; use --help")
	}
	if fs.NArg() != 0 {
		return domain.Invalid("unexpected positional arguments")
	}
	if *semantic != "" && (!filepath.IsAbs(*semantic) || filepath.Clean(*semantic) != *semantic || strings.ContainsAny(*semantic, "\x00\r\n")) {
		return domain.Invalid("--semantic-artifacts requires a clean absolute directory")
	}
	if *auditEvaluation && !filepath.IsAbs(*dbPath) {
		return domain.Invalid("--knowledge-audit-evaluation requires explicit absolute --db")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return err
	}
	loc, err := resolve(*project, "project", *dbPath, false)
	if err != nil {
		return err
	}
	if loc.connection.Mode == "remote" {
		return domain.Fail("not_available", "solo-serve serves only a local Core")
	}
	if loc.newConfig != nil {
		return domain.Fail("not_initialized", "project is not initialized; run init")
	}
	reader, ok := in.(io.ReadCloser)
	if !ok {
		reader = io.NopCloser(in)
	}
	writer, ok := out.(io.WriteCloser)
	if !ok {
		writer = outputCloser{out}
	}
	meaning := soloMeaning{root: *semantic, project: "project:" + loc.scope.ProjectID}
	// The skill is the solo-instructions text of this project, built from the
	// project binding alone; every session of the Core serves the same one.
	skill := soloServeSkill("project:"+loc.scope.ProjectID, diagnostics)
	primary, err := openSoloPrimary(ctx, loc.dbPath, loc.connection.CoreID, principal, meaning, skill, diagnostics, *auditEvaluation)
	if err == nil {
		return primary.serve(ctx, reader, writer)
	}
	if _, owned := store.OwnedElsewhere(err); !owned && !errors.Is(err, store.ErrOwnerFileBusy) {
		return err
	}
	if *auditEvaluation {
		return domain.NotAvailable("Knowledge audit evaluation cannot attach to an existing owner")
	}
	// The lease root passed the private directory rule when the open above
	// reached the lease; a channel in it was created by a local owner.
	root, rootErr := store.LocalOwnerRoot()
	if rootErr != nil {
		return err
	}
	takeover := soloTakeover{dbPath: loc.dbPath, identity: loc.connection.CoreID, principal: principal, root: root, meaning: meaning, skill: skill, diagnostics: diagnostics}
	front := soloFront{out: writer}
	return front.run(ctx, reader, takeover.backend)
}

// soloServeSkill is the skill every session of this server offers. It is an
// optional component like those openSoloPrimary composes: one that cannot be
// built stays unavailable, is named on stderr (never with its text), and memory
// is served without it.
func soloServeSkill(scope string, diagnostics io.Writer) *memmcp.Skill {
	skill, err := soloSkill(scope)
	if err != nil {
		fmt.Fprintf(diagnostics, "solo-serve: usage skill unavailable: %v\n", api.PublicError(err).Message)
		return nil
	}
	return skill
}

// soloServeTakeover bounds how long an attached process looks for a serving
// process, or for the free Core, before it gives up by name. Tests shorten it.
var soloServeTakeover = 10 * time.Second

const (
	// A process whose own serving of the Core ended this many times within
	// the window gives up instead of reopening the store again: the Core
	// does not stop that often because of clients.
	soloServeStops      = 3
	soloServeStopWindow = 30 * time.Second
)

// soloTakeover is how an attached process finds who serves the Core.
type soloTakeover struct {
	dbPath, identity, principal, root string
	meaning                           soloMeaning
	skill                             *memmcp.Skill
	diagnostics                       io.Writer

	mu    sync.Mutex
	stops []time.Time
	last  error
}

// backend returns the process that owns the Core, reached over the local
// channel, or this process serving it, once the Core is free. The Core is
// the one the store file names, and it must be the project's: the channel is
// never chosen by the project configuration alone. A Core owned by a process
// that accepts no local clients (another command) is refused with the owner
// lease's own refusal after the wait.
func (t *soloTakeover) backend(ctx context.Context) (io.ReadWriteCloser, error) {
	t.mu.Lock()
	recent := 0
	for _, stop := range t.stops {
		if time.Since(stop) < soloServeStopWindow {
			recent++
		}
	}
	last := t.last
	t.mu.Unlock()
	if recent >= soloServeStops {
		if last == nil {
			last = domain.Fail("not_available", "the Core stops as soon as this process serves it")
		}
		return nil, last
	}
	deadline := time.Now().Add(soloServeTakeover)
	for {
		primary, err := openSoloPrimary(ctx, t.dbPath, t.identity, t.principal, t.meaning, t.skill, t.diagnostics)
		if err == nil {
			return t.own(ctx, primary), nil
		}
		owned, held := store.OwnedElsewhere(err)
		if held {
			if owned != t.identity {
				return nil, domain.Invalid("project configuration does not match the selected Core identity")
			}
			if conn, dialErr := soloAttachDial(ctx, t.root, owned); dialErr == nil {
				return conn, nil
			}
		} else if !errors.Is(err, store.ErrOwnerFileBusy) {
			return nil, err
		}
		// While a primary is starting or stopping its witness can be absent.
		// Only retry ownership in that case; dialing needs a fresh witness.
		if !time.Now().Before(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// soloOwnBackend is this process serving its own client after a takeover:
// the same server as a first process runs, reached through the front.
type soloOwnBackend struct {
	io.Reader
	io.Writer
	stop func()
}

func (b soloOwnBackend) Close() error {
	b.stop()
	return nil
}

func (t *soloTakeover) own(ctx context.Context, primary *soloPrimary) io.ReadWriteCloser {
	requests, toServer := io.Pipe()
	fromServer, responses := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := primary.serve(ctx, requests, responses)
		if err != nil {
			fmt.Fprintf(t.diagnostics, "solo-serve: serving stopped: %v\n", api.PublicError(err).Message)
		}
		// Counted whoever ended it: a server the front stopped is not
		// followed by another takeover.
		t.mu.Lock()
		if len(t.stops) == soloServeStops {
			t.stops = t.stops[1:]
		}
		t.stops, t.last = append(t.stops, time.Now()), err
		t.mu.Unlock()
		// The front sees the end of the server as the end of its stream.
		responses.Close()
		requests.Close()
	}()
	return soloOwnBackend{Reader: fromServer, Writer: toServer, stop: func() {
		// EOF ends the server as a departing client does; a reply nobody
		// will read must not hold it.
		toServer.Close()
		fromServer.CloseWithError(io.ErrClosedPipe)
		<-done
	}}
}

// soloPrimary is the process that holds the owner lease of a Core.
type soloPrimary struct {
	db      *store.Store
	service *api.AuthorizedService
	server  *memmcp.AuthorizedServer
	channel *soloAttachServer
	// meaning: search by meaning is composed; its worker runs in serve.
	meaning     bool
	diagnostics io.Writer
}

// soloMeaning is the optional search by meaning of quipu_search: the
// directory that holds the pinned .local/ model files (empty: words only)
// and the served project scope whose memories are embedded.
type soloMeaning struct{ root, project string }

// openSoloMeaningModel is replaced by tests that count or fake inferences.
var openSoloMeaningModel = func(root string) (api.MeaningModel, error) { return openInstalledModel(root) }

// openSoloPrimary takes the owner lease and composes the server. A Core
// another process owns is refused with the lease's refusal
// (store.OwnedElsewhere), before identity is compared. skill is offered by
// the server and by every attached session.
func openSoloPrimary(ctx context.Context, dbPath, identity, principal string, meaning soloMeaning, skill *memmcp.Skill, diagnostics io.Writer, auditEvaluation ...bool) (primary *soloPrimary, err error) {
	db, err := store.OpenLocalOwned(ctx, dbPath, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			db.Close()
		}
	}()
	if identity != db.Identity() {
		return nil, domain.Invalid("project configuration does not match the selected Core identity")
	}
	if err = db.VerifyLocalOwner(principal); err != nil {
		return nil, err
	}
	// Integrity and restore are composed best effort: a component that cannot
	// be composed stays not_available, is named on stderr, and the rest is
	// served (TASK-144, 144d).
	unavailable := func(component string, err error) {
		fmt.Fprintf(diagnostics, "solo-serve: %s unavailable: %v\n", component, api.PublicError(err).Message)
	}
	layout, layoutErr := soloServeLayout(dbPath)
	private := layoutErr == nil
	if !private {
		unavailable("integrity and restore", layoutErr)
	}
	for _, dir := range []string{layout.root, layout.integrity, layout.restore} {
		if !private {
			break
		}
		if dirErr := store.EnsureLocalPrivateDir(dir); dirErr != nil {
			unavailable("integrity and restore", dirErr)
			private = false
		}
	}
	if private {
		worker, why := soloServeWorker(layout.integrity)
		if why != nil {
			unavailable("integrity steps", why)
		}
		if deliveryErr := db.ConfigureSoloIntegrityDelivery(layout.integrity, worker); deliveryErr != nil {
			unavailable("integrity", deliveryErr)
		}
	}
	owner := localOwner{principal: principal, store: db}
	var service *api.AuthorizedService
	journal := private
	if journal {
		if journalErr := db.PrepareSoloErasureJournal(ctx, layout.journal); journalErr != nil {
			unavailable("restore", journalErr)
			journal = false
		}
	}
	if journal {
		service, err = api.NewAuthorizedErasure(db, owner, nil, api.ErasureConfiguration{Journal: layout.journal})
	} else {
		service, err = api.NewAuthorized(db, owner, nil)
	}
	if err != nil {
		return nil, err
	}
	if err = bootstrapOwner(ctx, db, service, principal); err != nil {
		return nil, err
	}
	if err = service.ConfigureSoloOperations(api.SoloOperationsConfiguration{Binding: soloServeBinding, RequireIntegritySession: true}); err != nil {
		return nil, err
	}
	if journal {
		if restoreErr := service.ConfigureSoloRestoreOperations(api.SoloRestoreConfiguration{Root: layout.restore}); restoreErr != nil {
			unavailable("restore", restoreErr)
		}
	}
	// Search by meaning is composed only here, in the process that owns the
	// store: attached clients reach it through this service. The model is
	// opened later, in the background (serve), so neither start-up nor the
	// MCP handshake waits for it; until then, and for good when its files are
	// absent, altered or loosely protected, search reports that it matched
	// words only. The reason is named once on stderr, without content.
	meaningOn := false
	if meaning.root != "" {
		root := meaning.root
		meaningErr := service.ConfigureMeaningSearch(api.MeaningSearchConfiguration{
			Open:    func() (api.MeaningModel, error) { return openSoloMeaningModel(root) },
			Project: meaning.project,
			Unavailable: func(note string) {
				fmt.Fprintf(diagnostics, "solo-serve: search by meaning unavailable: %s\n", note)
			},
		})
		if meaningErr != nil {
			unavailable("search by meaning", meaningErr)
		}
		meaningOn = meaningErr == nil
	}
	server, err := memmcp.NewAuthorizedOptions(service, memmcp.AuthorizedOptions{Skill: skill, Tasks: true, OwnerConfirmation: true, KnowledgeAuditEvaluation: len(auditEvaluation) == 1 && auditEvaluation[0]})
	if err != nil {
		return nil, err
	}
	primary = &soloPrimary{db: db, service: service, server: server, meaning: meaningOn, diagnostics: diagnostics}
	// Further clients of the same owner are served best effort as well: a
	// channel that cannot be opened leaves them refused by the owner lease.
	root, channelErr := store.LocalOwnerRoot()
	if channelErr == nil {
		primary.channel, channelErr = soloAttachListen(root, db.Identity(), service)
	}
	if channelErr == nil {
		// Set before serve starts the channel: no session exists yet.
		primary.channel.skill = skill
	}
	if channelErr != nil {
		unavailable("local clients", channelErr)
	}
	return primary, nil
}

// serve runs the server for its own client on reader and writer, and for
// every attached one, until its own client disconnects.
func (p *soloPrimary) serve(ctx context.Context, reader io.ReadCloser, writer io.WriteCloser) error {
	defer p.db.Close()
	serving, stop := context.WithCancel(ctx)
	defer stop()
	worker := make(chan error, 1)
	go func() {
		// A worker that stops (owner authority lost, State unavailable) stops
		// the server too: admitted intake must not wait unprocessed.
		err := soloServeStateWorker(serving, p.service, nil, soloStateIdleBound, nil)
		if err != nil {
			stop()
		}
		worker <- err
	}()
	if p.channel != nil {
		go p.channel.serve(serving)
	}
	meaning := make(chan struct{})
	if p.meaning {
		go func() {
			defer close(meaning)
			// The worker ends with serving and closes the model before the
			// store closes; a refusal only leaves search word-only.
			if err := p.service.RunMeaningWorker(serving); err != nil && serving.Err() == nil {
				fmt.Fprintf(p.diagnostics, "solo-serve: search by meaning stopped: %s\n", api.PublicError(err).Message)
			}
		}()
	} else {
		close(meaning)
	}
	err := p.server.Run(serving, reader, writer)
	// A client that disconnects while the session is still finishing a call
	// ends it with context.Canceled, or with a write to the stdio pipe the
	// session has already closed after the client's EOF; unless the caller
	// (or the worker) stopped the server, that is a normal end of the stdio
	// session.
	if serving.Err() == nil && (errors.Is(err, context.Canceled) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed)) {
		err = nil
	}
	stop()
	// Attached sessions end with the serving process, before the store
	// closes; their clients move to the next one.
	if p.channel != nil {
		p.channel.close()
	}
	<-meaning
	return errors.Join(err, <-worker)
}
