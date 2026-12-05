// Package cli translates command-line arguments to the shared service.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	memmcp "github.com/ajadi/quipu3/internal/mcp"
	"github.com/ajadi/quipu3/internal/store"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

type tags []string

func (t *tags) String() string         { return fmt.Sprint([]string(*t)) }
func (t *tags) Set(value string) error { *t = append(*t, value); return nil }

func Run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(out, "quipu3 <init|discover|serve|solo-serve|solo-instructions|remote-serve|write|search|get|stats|intake|cutover> [flags]\nUse quipu3 <command> --help. Memory is local; project scope is the default.")
		return 0
	}
	if args[0] == "--version" {
		fmt.Fprintln(out, memmcp.Version)
		return 0
	}
	if err := run(ctx, args, in, out, errOut); err != nil {
		e := api.PublicError(err)
		_ = json.NewEncoder(errOut).Encode(map[string]any{"error": e})
		switch e.Code {
		case "invalid_argument":
			return 2
		case "not_found", "not_initialized":
			return 3
		case "policy_rejected":
			return 4
		case "not_available":
			return 5
		case "canceled":
			return 130
		default:
			return 1
		}
	}
	return 0
}

func run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) error {
	command := args[0]
	if command == "cutover" {
		return runCutover(ctx, args[1:], in, out)
	}
	if command == "intake" {
		return runIntake(ctx, args[1:], in, out)
	}
	if command == "remote-serve" {
		return runRemoteServe(ctx, args[1:], out)
	}
	if command == "solo-serve" {
		return runSoloServe(ctx, args[1:], in, out, errOut)
	}
	if command == "solo-instructions" {
		return runSoloInstructions(args[1:], out)
	}
	switch command {
	case "init", "discover", "serve", "write", "search", "get", "stats":
	default:
		return domain.Invalid("unknown command")
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", "", "project directory")
	scope := fs.String("scope", "project", "project or global")
	dbPath := fs.String("db", "", "explicit database file (does not change scope)")
	var content, query, id, class, kind, session, confidence, importance, from, until, author, act, reference string
	var fromStdin, explain bool
	var tagValues tags
	var limit, tokenBudget int
	if command == "write" {
		fs.StringVar(&content, "content", "", "memory content")
		fs.BoolVar(&fromStdin, "stdin", false, "read content from stdin")
		fs.StringVar(&confidence, "confidence", "", "confidence in [0,1]")
		fs.StringVar(&importance, "importance", "", "importance in [0,1]")
		fs.StringVar(&from, "valid-from", "", "RFC3339 timestamp")
		fs.StringVar(&until, "valid-until", "", "RFC3339 timestamp")
		fs.StringVar(&author, "author", "", "user, assistant, system, unknown")
		fs.StringVar(&act, "source-act", "", "assertion, question, inference, unknown")
		fs.StringVar(&reference, "reference", "", "provenance reference")
	}
	if command == "write" || command == "search" {
		fs.StringVar(&class, "memory-class", "", "episodic, semantic, procedural")
		fs.StringVar(&kind, "kind", "", "memory kind")
		fs.StringVar(&session, "session-id", "", "session ID")
		fs.Var(&tagValues, "tag", "tag; repeat for multiple tags")
	}
	if command == "search" {
		fs.StringVar(&query, "query", "", "literal search terms")
		fs.IntVar(&limit, "limit", 10, "maximum results (1..100)")
		fs.IntVar(&tokenBudget, "token-budget", 0, "estimated token budget for the serialized results; 0 means none")
		fs.BoolVar(&explain, "explain", false, "include retrieval stage reports and per-candidate contributions")
	}
	if command == "get" {
		fs.StringVar(&id, "id", "", "atom UUID")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return nil
	} else if err != nil {
		return domain.Invalid("invalid command flags; use --help")
	}
	if fs.NArg() != 0 {
		return domain.Invalid("unexpected positional arguments")
	}
	if command == "discover" && *scope != "project" {
		return domain.Invalid("discovery requires an explicit project binding")
	}
	if command == "search" && limit < 1 {
		return domain.Invalid("limit must be between 1 and 100")
	}
	var request domain.WriteRequest
	if command == "write" {
		explicitContent := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "content" {
				explicitContent = true
			}
		})
		if explicitContent == fromStdin {
			return domain.Invalid("provide exactly one of --content or --stdin")
		}
		if fromStdin {
			data, err := io.ReadAll(io.LimitReader(in, domain.MaxContentBytes+1))
			if err != nil {
				return err
			}
			content = string(data)
		}
		var err error
		request = domain.WriteRequest{Content: content, MemoryClass: class, Kind: kind, SessionID: session, Tags: tagValues, Provenance: domain.Provenance{Author: author, SourceAct: act, Reference: reference}}
		if request.Confidence, err = number(confidence); err != nil {
			return err
		}
		if request.Importance, err = number(importance); err != nil {
			return err
		}
		if request.ValidFrom, err = timestamp(from); err != nil {
			return err
		}
		if request.ValidUntil, err = timestamp(until); err != nil {
			return err
		}
	}
	loc, err := resolve(*project, *scope, *dbPath, command == "init")
	if err != nil {
		return err
	}
	if loc.connection.Mode == "remote" {
		return domain.Fail("not_available", "configured remote Core is unavailable in this build")
	}
	// A pre-existing project binding must not make a new database merely because
	// its caller supplied init or --db. Only global bootstrap and a new project
	// configuration may create a Core.
	createStore := command == "init" && (loc.scope.Mode == "global" || loc.newConfig != nil)
	db, err := store.OpenOwned(ctx, loc.dbPath, createStore)
	if err != nil {
		return err
	}
	defer db.Close()
	service := api.New(db, nil)
	var discovery api.Discovery
	if loc.scope.Mode == "project" {
		expectedCoreID := loc.connection.CoreID
		if loc.newConfig != nil {
			loc.newConfig.Connection.CoreID = db.Identity()
			if err = publishConfig(loc); err != nil {
				return err
			}
			expectedCoreID = loc.newConfig.Connection.CoreID
		} else if loc.connection.CoreID != db.Identity() {
			return domain.Invalid("project configuration does not match the selected Core identity")
		}
		if command == "init" {
			if err = db.RegisterProject(ctx, loc.scope.ProjectID); err != nil {
				return err
			}
		}
		discovery, err = service.Discover(ctx, api.DiscoveryRequest{CoreID: expectedCoreID, ProjectID: loc.scope.ProjectID})
		if err != nil {
			return err
		}
	}
	var result any
	switch command {
	case "discover":
		result = discovery
	case "init":
		result = map[string]any{"scope": loc.scope, "database": loc.dbPath, "core_id": db.Identity(), "initialized": true, "schema_version": store.SchemaVersion}
		if loc.scope.Mode == "project" {
			result.(map[string]any)["discovery"] = discovery
		}
		if db.UpgradeBackup != "" {
			result.(map[string]any)["upgrade_backup"] = db.UpgradeBackup
		}
		if len(db.UpgradeIndexRebuilds) > 0 {
			result.(map[string]any)["vector_index_rebuilds"] = db.UpgradeIndexRebuilds
		}
	case "write":
		request.Scope = loc.scope
		a, err := service.Write(ctx, request)
		if err != nil {
			return err
		}
		result = map[string]any{"atom": a}
	case "search":
		request := domain.SearchRequest{Scope: loc.scope, Query: query, Limit: limit, TokenBudget: tokenBudget, MemoryClass: class, Kind: kind, SessionID: session, Tags: tagValues}
		res, err := service.Retrieve(ctx, request)
		if err != nil {
			return err
		}
		if explain {
			result = map[string]any{"results": res.Candidates, "retrieval": "lexical", "stages": res.Stages}
			break
		}
		hits := make([]domain.SearchHit, 0, len(res.Candidates))
		for _, c := range res.Candidates {
			hits = append(hits, domain.SearchHit{Atom: c.Atom, Score: c.Score})
		}
		envelope := map[string]any{"results": hits, "retrieval": "lexical"}
		// A token budget can empty the result set, and an empty set on its own cannot be
		// told apart from a genuine no-match. So whenever a token budget was applied — the
		// caller asked for it, and only then — the plain envelope carries the same
		// accounting --explain puts on the budget stage: dropped > 0 means results were
		// trimmed away, dropped == 0 means this is what matched.
		for _, stage := range res.Stages {
			if stage.Tokens != nil {
				envelope["token_budget"] = stage.Tokens
				break
			}
		}
		result = envelope
	case "get":
		a, err := service.Get(ctx, loc.scope, id)
		if err != nil {
			return err
		}
		result = map[string]any{"atom": a}
	case "stats":
		result, err = service.Stats(ctx, loc.scope)
		if err != nil {
			return err
		}
	case "serve":
		server, err := memmcp.New(service, loc.scope)
		if err != nil {
			return err
		}
		reader, ok := in.(io.ReadCloser)
		if !ok {
			reader = io.NopCloser(in)
		}
		writer, ok := out.(io.WriteCloser)
		if !ok {
			writer = outputCloser{out}
		}
		return server.Run(ctx, &protocol.IOTransport{Reader: reader, Writer: writer, MaxLineLength: 1024 * 1024})
	}
	return json.NewEncoder(out).Encode(result)
}

type outputCloser struct{ io.Writer }

func (outputCloser) Close() error { return nil }

func number(value string) (*float64, error) {
	if value == "" {
		return nil, nil
	}
	n, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return nil, domain.Invalid("invalid numeric argument")
	}
	return &n, nil
}
func timestamp(value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, domain.Invalid("invalid timestamp; use RFC3339")
	}
	return &t, nil
}
