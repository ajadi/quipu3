package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/memoryquery"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

const ClientToolsVersion = "client-tools/v1"

// ServeClientHTTP is called only after the remote boundary authenticates and
// bounds the request. Each POST has an ephemeral SDK session, without replay.
// The SDK sees only publication tickets; protected bytes reach the wire from
// within the grant-aware Core sink.
func ServeClientHTTP(w http.ResponseWriter, r *http.Request, client *api.ClientService, project string) {
	serveClientHTTP(w, r, client, project, false, nil, false)
}

// ServeNotesClientHTTP is opted into only by the separate server build. The
// original six-tool profile and local Solo interface remain unchanged. skill,
// when not nil, is offered over the Skills extension (skill.go); the remote
// boundary chooses it from the already authenticated grant.
func ServeNotesClientHTTP(w http.ResponseWriter, r *http.Request, client *api.ClientService, project string, skill *Skill, auditEvaluation bool) {
	serveClientHTTP(w, r, client, project, true, skill, auditEvaluation)
}

func serveClientHTTP(w http.ResponseWriter, r *http.Request, client *api.ClientService, project string, notes bool, skill *Skill, auditEvaluation bool) {
	publications := &publications{}
	defer publications.close()
	server := protocol.NewServer(&protocol.Implementation{Name: "Quipu Core", Version: Version + "+client-tools.v1"}, skill.serverOptions())
	server.AddReceivingMiddleware(func(next protocol.MethodHandler) protocol.MethodHandler {
		return func(ctx context.Context, method string, request protocol.Request) (protocol.Result, error) {
			// SDK handler contexts intentionally detach cancellation. Restore the
			// native HTTP lifetime for reads AND durable intake. Do not cancel on
			// handler return: deferred publication runs after the SDK returns a
			// content-free ticket. The outer request owns this bounded lifetime.
			deadline, ok := r.Context().Deadline()
			if !ok {
				return nil, domain.NotAvailable("bounded HTTP request")
			}
			work, cancel := context.WithDeadline(ctx, deadline)
			stop := context.AfterFunc(r.Context(), cancel)
			context.AfterFunc(work, func() { stop() })
			if r.Context().Err() != nil {
				cancel()
			}
			ctx = work
			result, err := next(ctx, method, request)
			if call, ok := result.(*protocol.CallToolResult); ok && call.IsError && call.StructuredContent == nil {
				payload := map[string]any{"error": api.PublicError(domain.Invalid("arguments do not match the tool schema"))}
				raw, _ := json.Marshal(payload)
				call.Content = []protocol.Content{&protocol.TextContent{Text: string(raw)}}
				call.StructuredContent = payload
			}
			return result, err
		}
	})
	if auditEvaluation && notes && client.SupportsKnowledgeAudit() {
		addKnowledgeAuditTool(server, publications, false, func(ctx context.Context, r domain.KnowledgeAuditRequest, sink func(context.Context, []byte) error) error {
			return client.DeliverKnowledgeAudit(ctx, project, r, sink)
		})
	}
	valid := func(version string) error {
		if version != ClientToolsVersion {
			return domain.Invalid("unsupported client tool version")
		}
		return nil
	}
	if notes {
		protocol.AddTool(server, &protocol.Tool{Name: "quipu_notes_search", Description: "Search reported client notes in the granted project. Use this for an explicit need to recall a project rule or prior observation, with an intent-derived question and a small limit. Verify that the result actually supports the requested action, and check the applicable source version and authority before acting. Order: an exact note or receipt ID; then notes whose text or one of whose tags contains the query, ignoring case; then, only while the server's local multilingual model is active, the remaining slots up to limit are filled with the nearest-meaning notes in any language, without a relevance cutoff. Each item's match names its stage: exact, text or meaning. A meaning item is not a match, only the nearest note left, and may be unrelated: judge it yourself. A found exact ID answers with that note alone. For any other query, unless stop_reason is budget_exhausted, the text items are every current note you may read whose text or a tag contains the query; budget_exhausted means a limit was reached (limit, at most 32, the bytes one search reads, or the 64 KiB response) and more text matches may exist, with no way to continue past them. The meaning fill stops before the 64 KiB response bound, so fewer than limit items can be returned. completeness is incomplete with stop_reason insufficient_evidence for every query except a found exact ID, because no sufficiency criterion is recorded; it does not mean that a note is missing. Only the current version of a corrected note is returned, as raw stored text (including any tags) with bounded Evidence/Assertion provenance and reported_at, when the host received that version (host clock, not the device's claimed time). Among substring matches, notes the owner confirmed come first; only such an item carries confirmation {confirmed_by, confirmed_at, statement}, the statement the owner accepted and when. Every other item is an unconfirmed report, not accepted Knowledge. The nearest-meaning notes are chosen by closeness alone; among them a confirmed note comes before an unconfirmed note only when the two are closer to each other than either is to the query (the same subject). No relevance cutoff. An item whose returned version has a well-formed tag recheck-by:YYYY-MM-DD also carries recheck {by, due}: the earliest such date and whether that UTC day has passed. The mark is shown only; nothing is hidden, demoted, reordered or expired by date, and a note is rechecked by a client.note/2 correction of its current version. A note version the owner explicitly expired or retracted is never returned, by text, meaning or ID. No Solo correction/supersession parity."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
			Version string `json:"version"`
			Query   string `json:"query"`
			Limit   int    `json:"limit,omitempty"`
		}) (*protocol.CallToolResult, any, error) {
			if err := valid(args.Version); err != nil {
				return toolError(err)
			}
			if args.Limit == 0 {
				args.Limit = 16
			}
			if args.Limit < 1 || args.Limit > 32 {
				return toolError(domain.Invalid("notes result limit must be 1..32"))
			}
			id, err := api.NewID()
			if err != nil {
				return toolError(err)
			}
			request := memoryquery.Request{Operation: memoryquery.Operation, QueryID: id, Selector: memoryquery.Selector{CurrentProject: project, RelatedScopes: []string{}}, Text: args.Query, Budget: memoryquery.Budget{Results: args.Limit, Candidates: 128, Milliseconds: 10000}}
			raw, err := json.Marshal(request)
			if err != nil {
				return toolError(err)
			}
			return publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
				return client.DeliverNotesQuery(ctx, project, raw, func(work context.Context, payload []byte) error { return publishHTTPContext(work, sink, payload) })
			})
		})
	}
	read := func(ctx context.Context, operation string, query scopepolicy.Query) (*protocol.CallToolResult, any, error) {
		return publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return client.DeliverOperation(ctx, project, operation, query, func(payload []byte, deadline time.Time) error {
				work, cancel := context.WithDeadline(ctx, deadline)
				defer cancel()
				return publishHTTPContext(work, sink, payload)
			})
		})
	}
	searchDescription := "Basic project-only lexical search. A successful response with count 0 and empty records means this lexical search found no records. Requires client-tools/v1; advanced plans and KnowledgeState are unsupported in this profile."
	if notes {
		searchDescription += " To recall a reported project rule or observation by intent, use quipu_notes_search. After an empty lexical result, try one small quipu_notes_search with an intent-derived question if reported notes are relevant."
	}
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_search", Description: searchDescription}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string `json:"version"`
		Query   string `json:"query"`
		Limit   int    `json:"limit,omitempty"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		return read(ctx, "search", scopepolicy.Query{Text: args.Query, Limit: args.Limit})
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_get", Description: "Get a project-authorized record. Requires client-tools/v1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string `json:"version"`
		ID      string `json:"id"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		if err := domain.ValidateID(args.ID); err != nil {
			return toolError(err)
		}
		return read(ctx, "get", scopepolicy.Query{IDs: []string{args.ID}})
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_graph", Description: "Bounded project-only graph expansion. Requires client-tools/v1."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version   string                `json:"version"`
		Expansion domain.GraphExpansion `json:"expansion"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		return read(ctx, "graph_expand", scopepolicy.Query{Expansion: &args.Expansion})
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_prime", Description: "Prepare a fresh project-only Context Packet. Requires client-tools/v1; packet budget excludes MCP framing."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string                   `json:"version"`
		Entry   contextpolicy.Entry      `json:"entry"`
		Profile retrieval.ContextProfile `json:"profile"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		return publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return client.DeliverContextPacket(ctx, project, args.Entry, args.Profile, func(work context.Context, payload []byte) error {
				return publishHTTPContext(work, sink, payload)
			})
		})
	})
	writeDescription := "Admit one classified intake envelope under the client's separate action grants and WritePolicy. " +
		"Use client-tools/v1. A matching receipt has event_id and receipt_id, with status admitted for a new event or duplicate for the original unchanged event. " +
		"Report success only after checking this receipt. For an unsuccessful call inspect error.code and error.message."
	if notes {
		writeDescription += " For a reported note use event_type client.note/2 and envelope_version 1. " +
			"Include a new event_id, actor {kind,id,authority}, UTC occurred_at, context_hints {project}, provenance {version,origin}, and payload {text,statement_kind}. " +
			"Use the granted project ID without the project: prefix and observation for a new reported note. " +
			"For a correction under the same reporting grant use a new event_id, statement_kind correction and corrects_event_id set to the current note event ID from its receipt. " +
			"Use one envelope per note and check each receipt before reporting the write."
	}
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_write", Description: writeDescription}, func(ctx context.Context, request *protocol.CallToolRequest, args struct {
		Version  string         `json:"version" jsonschema:"Client tool version client-tools/v1"`
		Envelope map[string]any `json:"envelope" jsonschema:"One versioned intake event envelope"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		// The object type advertises the SDK schema only. SDK normalization
		// erases duplicate keys, numeric spelling and invalid surrogates; use
		// the original arguments for exact intake validation instead.
		var original struct {
			Version  string          `json:"version"`
			Envelope json.RawMessage `json:"envelope"`
		}
		if err := domain.DecodeExactJSON(request.Params.Arguments, &original, 256<<10); err != nil {
			return toolError(domain.Invalid("invalid intake envelope"))
		}
		if err := valid(original.Version); err != nil {
			return toolError(err)
		}
		receipt, err := client.Intake(ctx, original.Envelope)
		if err != nil {
			return toolError(err)
		}
		return nil, map[string]any{"receipt": receipt}, nil
	})
	protocol.AddTool(server, &protocol.Tool{Name: "quipu_resume", Description: "Resume an existing project-only working context with an expected revision token or explicit refresh. Requires client-tools/v1 and working-context/v1; does not save or revise recipes."}, func(ctx context.Context, _ *protocol.CallToolRequest, args struct {
		Version string                         `json:"version"`
		Resume  retrieval.WorkingContextResume `json:"resume"`
	}) (*protocol.CallToolResult, any, error) {
		if err := valid(args.Version); err != nil {
			return toolError(err)
		}
		return publications.deferCall(ctx, func(ctx context.Context, sink func([]byte) error) error {
			return client.DeliverWorkingContext(ctx, project, args.Resume, func(work context.Context, payload []byte) error {
				return publishHTTPContext(work, sink, payload)
			})
		})
	})
	if err := skill.register(server); err != nil {
		http.Error(w, "skill unavailable", http.StatusServiceUnavailable)
		return
	}
	writer := &clientHTTPWriter{ResponseWriter: w, ctx: r.Context(), publications: publications}
	handler := protocol.NewStreamableHTTPHandler(func(*http.Request) *protocol.Server { return server }, &protocol.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 256 << 10})
	handler.ServeHTTP(writer, r)
}

// sink's context is transported privately to the writer, never serialized in
// SDK results. The sink is synchronous within a single request publication.
type httpPublicationContextKey struct{}

func publishHTTPContext(work context.Context, sink func([]byte) error, payload []byte) error {
	// The writer callback is installed in the delivery context below.
	writer, ok := work.Value(httpPublicationContextKey{}).(*clientHTTPWriter)
	if !ok {
		return domain.NotAvailable("HTTP publication context")
	}
	writer.work = work
	defer func() { writer.work = nil }()
	return sink(payload)
}

type clientHTTPWriter struct {
	http.ResponseWriter
	ctx          context.Context
	work         context.Context
	publications *publications
	attempted    bool
}

func (w *clientHTTPWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *clientHTTPWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(status)
}

func (w *clientHTTPWriter) Write(raw []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store")
	var response struct {
		Result struct {
			StructuredContent map[string]json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &response) != nil {
		return w.ResponseWriter.Write(raw)
	}
	ticketRaw, protected := response.Result.StructuredContent["_quipu_publication"]
	if !protected {
		return w.ResponseWriter.Write(raw)
	}
	var ticket string
	_ = json.Unmarshal(ticketRaw, &ticket)
	call, found := w.publications.take(ticket)
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(raw, &outer); err != nil {
		return 0, err
	}
	write := func(work context.Context, payload []byte, isError bool) error {
		if w.attempted {
			return domain.Invalid("response already attempted")
		}
		deadline, ok := work.Deadline()
		if !ok || work.Err() != nil || !time.Now().Before(deadline) {
			return domain.Fail("canceled", "publication deadline expired")
		}
		if nativeDeadline, ok := w.ctx.Deadline(); !ok || w.ctx.Err() != nil {
			return domain.Fail("canceled", "HTTP request ended")
		} else if nativeDeadline.Before(deadline) {
			deadline = nativeDeadline
		}
		result, err := json.Marshal(&protocol.CallToolResult{IsError: isError, Content: []protocol.Content{&protocol.TextContent{Text: string(payload)}}, StructuredContent: json.RawMessage(payload)})
		if err != nil {
			return err
		}
		outer["result"] = result
		wire, err := json.Marshal(outer)
		if err != nil {
			return err
		}
		controller := http.NewResponseController(w.ResponseWriter)
		if err := controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
		requestDeadline, _ := w.ctx.Deadline()
		defer controller.SetWriteDeadline(requestDeadline)
		w.attempted = true
		if _, err = w.ResponseWriter.Write(wire); err != nil {
			return err
		}
		if flusher, ok := w.ResponseWriter.(interface{ FlushError() error }); ok {
			return flusher.FlushError()
		}
		if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
			flusher.Flush()
			return nil
		}
		return domain.NotAvailable("direct HTTP publication writer")
	}
	var err error
	if !found {
		err = domain.Fail("canceled", "publication is no longer available")
	} else {
		ctx, cancel := context.WithCancel(context.WithValue(call.ctx, httpPublicationContextKey{}, w))
		defer cancel()
		stop := context.AfterFunc(w.ctx, cancel)
		defer stop()
		if w.ctx.Err() != nil {
			cancel()
		}
		err = call.deliver(ctx, func(payload []byte) error { return write(w.work, payload, false) })
	}
	if err != nil && !w.attempted {
		payload, marshalErr := json.Marshal(map[string]any{"error": api.PublicError(err)})
		if marshalErr != nil {
			return 0, marshalErr
		}
		err = write(w.ctx, payload, true)
	}
	if err != nil {
		return 0, err
	}
	return len(raw), nil
}
