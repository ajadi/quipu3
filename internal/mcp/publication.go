package mcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"sync"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Protected handlers return a content-free ticket. The connection consumes it
// synchronously, keeping the actual wire write inside the Core publication sink.
// This connection is for one local SDK session, not HTTP resumable buffering.
type publication struct {
	ctx     context.Context
	deliver func(context.Context, func([]byte) error) error
	stop    func() bool
}

type publications struct {
	mu      sync.Mutex
	closed  bool
	pending map[string]publication
}

const maxPendingPublications = 128

func (p *publications) deferCall(ctx context.Context, deliver func(context.Context, func([]byte) error) error) (*protocol.CallToolResult, any, error) {
	ticket, err := p.deferTicket(ctx, deliver)
	if err != nil {
		return toolError(err)
	}
	return nil, map[string]string{"_quipu_publication": ticket}, nil
}

// deferTicket registers deliver for the response to the request ctx belongs to
// and returns the one-shot ticket that stands for it until the connection
// consumes it. A tool result carries it in structuredContent, tasks/get in the
// structuredContent of its result member.
func (p *publications) deferTicket(ctx context.Context, deliver func(context.Context, func([]byte) error) error) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || ctx.Err() != nil {
		return "", domain.Fail("canceled", "session is closed or request canceled")
	}
	if len(p.pending) >= maxPendingPublications {
		return "", domain.NotAvailable("publication capacity")
	}
	if p.pending == nil {
		p.pending = make(map[string]publication)
	}
	ticket := rand.Text()
	stop := context.AfterFunc(ctx, func() {
		p.mu.Lock()
		delete(p.pending, ticket)
		p.mu.Unlock()
	})
	p.pending[ticket] = publication{ctx: ctx, deliver: deliver, stop: stop}
	return ticket, nil
}

func (p *publications) take(ticket string) (publication, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	call, ok := p.pending[ticket]
	delete(p.pending, ticket)
	if ok {
		call.stop()
	}
	return call, ok
}

func (p *publications) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for ticket, call := range p.pending {
		call.stop()
		delete(p.pending, ticket)
	}
}

type publicationTransport struct {
	reader       io.ReadCloser
	writer       io.WriteCloser
	publications *publications
}

func (t publicationTransport) Connect(ctx context.Context) (protocol.Connection, error) {
	return &publicationConnection{Connection: newDirectConnection(t.reader, t.writer), publications: t.publications, requests: make(map[jsonrpc.ID]requestLifetime)}, nil
}

type stdioPublicationContextKey struct{}
type stdioPublicationLease struct{ work context.Context }

func publishStdioContext(work context.Context, sink func([]byte) error, payload []byte) error {
	lease, ok := work.Value(stdioPublicationContextKey{}).(*stdioPublicationLease)
	if !ok {
		return domain.NotAvailable("stdio publication context")
	}
	lease.work = work
	defer func() { lease.work = nil }()
	return sink(payload)
}

type requestLifetime struct {
	ctx    context.Context
	cancel context.CancelFunc
}

type publicationConnection struct {
	protocol.Connection
	publications    *publications
	mu              sync.Mutex
	admissionClosed bool
	requests        map[jsonrpc.ID]requestLifetime
	writeMu         sync.Mutex
}

func (c *publicationConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	message, err := c.Connection.Read(ctx)
	if err != nil {
		c.cancelRequests()
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Read can finish decoding before Close seals admission. Check every message
	// under the insertion lock so buffered input cannot reopen the session.
	if c.admissionClosed {
		return nil, io.EOF
	}
	request, ok := message.(*jsonrpc.Request)
	if !ok {
		return message, nil
	}
	if request.ID.IsValid() {
		if _, duplicate := c.requests[request.ID]; duplicate || len(c.requests) >= maxPendingPublications {
			return nil, domain.Invalid("duplicate request ID or session capacity exceeded")
		}
		lifetime, cancel := context.WithCancel(ctx)
		c.requests[request.ID] = requestLifetime{ctx: lifetime, cancel: cancel}
	} else if request.Method == "notifications/cancelled" {
		var args struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(request.Params, &args) == nil {
			var value any
			if json.Unmarshal(args.RequestID, &value) == nil {
				switch value.(type) {
				case string, float64:
					id, idErr := jsonrpc.MakeID(value)
					if lifetime, exists := c.requests[id]; idErr == nil && exists {
						lifetime.cancel()
					}
				}
			}
		}
	}
	return message, nil
}

func (c *publicationConnection) cancelRequests() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.admissionClosed = true
	for id, lifetime := range c.requests {
		lifetime.cancel()
		delete(c.requests, id)
	}
}

func (c *publicationConnection) Close() error {
	c.cancelRequests()
	c.publications.close()
	return c.Connection.Close()
}

func (c *publicationConnection) Write(ctx context.Context, message jsonrpc.Message) error {
	// Serialize before acquiring the Core publication fence, so protected reads
	// cannot wait for another response while retaining publication authority.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	response, ok := message.(*jsonrpc.Response)
	var lifetime requestLifetime
	if ok {
		c.mu.Lock()
		lifetime = c.requests[response.ID]
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if lifetime.cancel != nil {
				lifetime.cancel()
			}
			delete(c.requests, response.ID)
		}()
	}
	if !ok || response.Error != nil {
		return c.Connection.Write(ctx, message)
	}
	// A tool result carries its ticket in its own structuredContent; the answer
	// to tasks/get of a completed task in that of its result member.
	var envelope struct {
		StructuredContent map[string]json.RawMessage `json:"structuredContent"`
		Result            *struct {
			StructuredContent map[string]json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal(response.Result, &envelope) != nil {
		return c.Connection.Write(ctx, message)
	}
	// The handle of a task is content-free: it needs no ticket and no fence.
	if flat, created, err := rewriteTaskCreation(response.Result, envelope.StructuredContent); created {
		if err != nil {
			return c.writePublicError(ctx, response, err, false)
		}
		return c.Connection.Write(ctx, &jsonrpc.Response{ID: response.ID, Result: flat, Extra: response.Extra})
	}
	rawTicket, protected := envelope.StructuredContent["_quipu_publication"]
	nested := false
	if !protected && envelope.Result != nil {
		rawTicket, protected = envelope.Result.StructuredContent["_quipu_publication"]
		nested = true
	}
	if !protected {
		return c.Connection.Write(ctx, message)
	}
	var ticket string
	_ = json.Unmarshal(rawTicket, &ticket)
	call, found := c.publications.take(ticket)
	writeResult := func(writeCtx context.Context, payload []byte, isError bool) error {
		return c.writeProtected(writeCtx, response, payload, isError, nested)
	}
	writeError := func(err error) error { return c.writePublicError(ctx, response, err, nested) }
	if !found {
		return writeError(domain.Fail("canceled", "publication is no longer available"))
	}
	if lifetime.ctx == nil {
		return writeError(domain.Fail("canceled", "request is no longer active"))
	}
	deliverCtx, cancel := context.WithCancel(call.ctx)
	defer cancel()
	stop := context.AfterFunc(lifetime.ctx, cancel)
	defer stop()
	if lifetime.ctx.Err() != nil {
		cancel()
	}
	// SDK writes suppress cancellation on their own transport context. Keep the
	// original handler context so cancellation still reaches the Core operation.
	if err := call.ctx.Err(); err != nil {
		return writeError(err)
	}
	attempted := false
	lease := &stdioPublicationLease{}
	err := call.deliver(context.WithValue(deliverCtx, stdioPublicationContextKey{}, lease), func(payload []byte) error {
		writeCtx := deliverCtx
		if lease.work != nil {
			writeCtx = lease.work
		}
		if err := writeCtx.Err(); err != nil {
			return err
		}
		if attempted {
			return domain.Invalid("publication sink can only be invoked once")
		}
		attempted = true
		// Closing the owned stdio endpoints interrupts a blocked write on cancel;
		// never retry a partially emitted protected frame in another context.
		stopWrite := context.AfterFunc(writeCtx, func() { _ = c.Close() })
		defer stopWrite()
		return writeResult(writeCtx, payload, false)
	})
	if attempted {
		// A partial/failed transport write must close the session, never emit a
		// second response or retry content outside the original authority fence.
		return err
	}
	if err == nil {
		err = domain.NotAvailable("publication")
	}
	return writeError(err)
}

// writeProtected writes the response to the request that carried a ticket,
// with payload as its tool result (content, structuredContent, isError). For a
// task answer the tool result is the result member; every other member of the
// SDK's response, including protocol annotations such as the private
// resultType and _meta, is preserved.
func (c *publicationConnection) writeProtected(ctx context.Context, response *jsonrpc.Response, payload []byte, isError, nested bool) error {
	result := protocol.CallToolResult{
		IsError:           isError,
		Content:           []protocol.Content{&protocol.TextContent{Text: string(payload)}},
		StructuredContent: json.RawMessage(payload),
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// Preserve SDK protocol annotations, including private resultType fields.
	var original, replacement map[string]json.RawMessage
	if err := json.Unmarshal(response.Result, &original); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &replacement); err != nil {
		return err
	}
	target := original
	if nested {
		target = map[string]json.RawMessage{}
		if err := json.Unmarshal(original["result"], &target); err != nil {
			return err
		}
	}
	for _, key := range []string{"content", "structuredContent", "isError"} {
		delete(target, key)
		if value, ok := replacement[key]; ok {
			target[key] = value
		}
	}
	if nested {
		if original["result"], err = json.Marshal(target); err != nil {
			return err
		}
	}
	raw, err = json.Marshal(original)
	if err != nil {
		return err
	}
	return c.Connection.Write(ctx, &jsonrpc.Response{ID: response.ID, Result: raw, Extra: response.Extra})
}

// writePublicError answers with the content-free public error as a tool
// result with isError.
func (c *publicationConnection) writePublicError(ctx context.Context, response *jsonrpc.Response, err error, nested bool) error {
	raw, marshalErr := json.Marshal(map[string]any{"error": api.PublicError(err)})
	if marshalErr != nil {
		return marshalErr
	}
	return c.writeProtected(ctx, response, raw, true, nested)
}
