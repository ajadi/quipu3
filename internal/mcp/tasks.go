package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	protocol "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tasks over MCP (SEP-2663, extension io.modelcontextprotocol/tasks, base
// revision 2026-07-28), on the local Solo stdio sessions only. A client that
// declares the extension in the _meta of its own tools/call of quipu_operations
// gets a task handle at once for the few owner operations whose repeated
// envelope returns their first answer, polls it with tasks/get, and may cancel
// it. Every other call, and every client without the extension, is served
// exactly as before.
//
// The success payload is never kept. The operation runs in the background with
// a sink that discards it; tasks/get of a completed task repeats the exact
// original envelope through the publication fence (publication.go), so the
// result reaches the wire only inside the Core sink, as the result member of
// the answer, under the authority the repetition itself proves. What a task
// keeps is its status, its timestamps, the exact request bytes (to repeat) and,
// for an operation that failed, the public error.

const (
	// TasksExtension is the capability key of the Tasks extension.
	TasksExtension = "io.modelcontextprotocol/tasks"

	tasksGet    = "tasks/get"
	tasksUpdate = "tasks/update"
	tasksCancel = "tasks/cancel"

	taskWorking   = "working"
	taskCompleted = "completed"
	taskFailed    = "failed"
	taskCancelled = "cancelled"

	taskResultCreated  = "task"
	taskResultComplete = "complete"

	// taskCreatedKey marks the content-free task handle a tools/call handler
	// returns; the connection turns it into the flat CreateTaskResult.
	taskCreatedKey = "_quipu_task"

	// A session runs at most taskMaxRunning operations as tasks and keeps at
	// most taskMaxRetained tasks; a call beyond either is answered synchronously,
	// never refused because of the limit.
	taskMaxRunning  = 2
	taskMaxRetained = 16
	// A task is kept for taskTTL from its creation, then discarded: the
	// session answers its id as unknown.
	taskTTL          = time.Hour
	taskPollInterval = time.Second
	taskMaxIDLength  = 128
	// Within this time a canceled operation is asked whether it committed.
	taskProbeBudget = 5 * time.Second

	taskCancelledMessage = "canceled before the operation completed; command.status shows what was applied"
	taskFailedMessage    = "the task could not be run"
)

// taskOperations are the operations that may become a task: owner operations
// with a durable command receipt whose repeated envelope (same command_id,
// same arguments) returns the first answer, proven by
// TestSoloTaskCandidatesReplayByEnvelope in internal/cli, over the stdio server,
// after the lease the call ran under has passed as well
// (TestSoloTaskLateReplay). restore.apply and rebuild.apply are not here: they
// run under the 60-second authorization lease of an integrity job, and repeating
// their envelope after it is refused with policy_rejected, so a task could not
// give its result back for its whole lifetime. Reads and every other operation
// stay synchronous.
var taskOperations = map[string]bool{"snapshot": true, "withdraw.apply": true}

// TaskOperations lists the operations that may become a task, sorted.
func TaskOperations() []string {
	names := make([]string, 0, len(taskOperations))
	for name := range taskOperations {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// taskView is the Task of the extension's schema: the same members in the
// CreateTaskResult and in the answer to tasks/get.
type taskView struct {
	TaskID         string `json:"taskId"`
	Status         string `json:"status"`
	StatusMessage  string `json:"statusMessage,omitempty"`
	CreatedAt      string `json:"createdAt"`
	LastUpdatedAt  string `json:"lastUpdatedAt"`
	TTLMs          int64  `json:"ttlMs"`
	PollIntervalMs int64  `json:"pollIntervalMs"`
}

// taskCreated is the CreateTaskResult: flat, with resultType task. It appears
// only as the response to the tools/call that created the task.
type taskCreated struct {
	ResultType string `json:"resultType"`
	taskView
}

type taskError struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type taskParams struct {
	protocol.ParamsBase
	TaskID string `json:"taskId"`
}

type taskUpdateParams struct {
	protocol.ParamsBase
	TaskID string `json:"taskId"`
	// No input is ever requested; whatever a client answers is ignored.
	InputResponses map[string]json.RawMessage `json:"inputResponses,omitempty"`
}

type taskGetResult struct {
	protocol.ResultBase
	ResultType string `json:"resultType"`
	taskView
	// Result is a CallToolResult placeholder holding a publication ticket; the
	// connection replaces its content inside the Core sink.
	Result json.RawMessage `json:"result,omitempty"`
	Error  *taskError      `json:"error,omitempty"`
}

type taskAckResult struct {
	protocol.ResultBase
	ResultType string `json:"resultType"`
}

// taskRecord is one task. Nothing in it is the operation's answer.
type taskRecord struct {
	id                     string
	request                []byte // the exact quipu_operations request object
	created, updated, ends time.Time
	status                 string
	message                string
	// failure is the public error of an operation that returned one: the task
	// is completed, and its result is that error, as a synchronous call's is.
	failure *domain.Error
	// fault is set for a task that could not run at all (a JSON-RPC internal
	// error); only then is the status failed.
	fault           bool
	cancel          context.CancelFunc
	cancelRequested bool
}

func (t *taskRecord) view() taskView {
	return taskView{TaskID: t.id, Status: t.status, StatusMessage: t.message, CreatedAt: taskTime(t.created), LastUpdatedAt: taskTime(t.updated),
		TTLMs: taskTTL.Milliseconds(), PollIntervalMs: taskPollInterval.Milliseconds()}
}

// taskTime is RFC 3339, UTC, whole seconds.
func taskTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// taskSnapshot is what tasks/get reads of a record, copied under the lock.
type taskSnapshot struct {
	view    taskView
	request []byte
	failure *domain.Error
	fault   bool
}

// taskRegistry belongs to one AuthorizedServer, so a task is bound to the
// session that created it: another session's registry does not know its id.
type taskRegistry struct {
	// run delivers one operation request to the Core under ctx; committed asks
	// whether a command that was canceled had committed. Both are composed with
	// the service in registerTasks, and replaced by tests.
	run       func(ctx context.Context, request []byte, sink func(context.Context, []byte) error) error
	committed func(ctx context.Context, request []byte) bool
	now       func() time.Time

	mu      sync.Mutex
	ctx     context.Context // the session's: canceled when it ends; nil before it begins
	cancel  context.CancelFunc
	closed  bool
	tasks   map[string]*taskRecord
	running int
	wait    sync.WaitGroup
}

// begin ties the registry to the session that starts under ctx.
func (r *taskRegistry) begin(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ctx, r.cancel = context.WithCancel(ctx)
}

// end cancels every running task of the ended session and waits for them: the
// Core must not be closed under an operation still using it.
func (r *taskRegistry) end() {
	r.mu.Lock()
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.wait.Wait()
}

func (r *taskRegistry) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// prune discards what has outlived its ttl; a task still running is canceled.
func (r *taskRegistry) prune(now time.Time) {
	for id, t := range r.tasks {
		if now.Before(t.ends) {
			continue
		}
		if t.status == taskWorking {
			t.cancel()
		}
		delete(r.tasks, id)
	}
}

// create registers a working task for request and starts it, or reports false
// when the session has no room: the caller then answers synchronously.
func (r *taskRegistry) create(request []byte) (taskView, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx == nil || r.closed || r.ctx.Err() != nil {
		return taskView{}, false
	}
	now := r.clock()
	r.prune(now)
	if r.running >= taskMaxRunning || len(r.tasks) >= taskMaxRetained {
		return taskView{}, false
	}
	ctx, cancel := context.WithCancel(r.ctx)
	t := &taskRecord{id: rand.Text(), request: bytes.Clone(request), created: now, updated: now, ends: now.Add(taskTTL), status: taskWorking, cancel: cancel}
	if r.tasks == nil {
		r.tasks = make(map[string]*taskRecord)
	}
	r.tasks[t.id] = t
	r.running++
	r.wait.Add(1)
	go r.execute(ctx, t)
	return t.view(), true
}

// execute runs the operation of t to its end. The sink discards the payload:
// it only records that the Core delivered it.
func (r *taskRegistry) execute(ctx context.Context, t *taskRecord) {
	defer r.wait.Done()
	defer t.cancel()
	var delivered atomic.Bool
	faulted := false
	var err error
	func() {
		defer func() {
			if recover() != nil {
				faulted = true
			}
		}()
		err = r.run(ctx, t.request, func(_ context.Context, _ []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !delivered.CompareAndSwap(false, true) {
				return domain.Invalid("publication sink can only be invoked once")
			}
			return nil
		})
	}()
	// A task canceled on request is asked, with a context that is not canceled,
	// whether its command committed. A session that ends has no reader left.
	r.mu.Lock()
	asked := t.cancelRequested && !r.closed
	r.mu.Unlock()
	committed := false
	if err != nil && !delivered.Load() && ctx.Err() != nil && asked && r.committed != nil {
		probe, stop := context.WithTimeout(context.WithoutCancel(ctx), taskProbeBudget)
		committed = r.committed(probe, t.request)
		stop()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running--
	t.updated = r.clock()
	switch {
	case faulted:
		t.status, t.fault, t.message = taskFailed, true, taskFailedMessage
	case err == nil && delivered.Load():
		t.status = taskCompleted
	case err == nil:
		// Nothing was delivered and nothing failed: as a synchronous call, report
		// that the publication did not happen.
		t.status, t.failure = taskCompleted, api.PublicError(domain.NotAvailable("publication"))
	case ctx.Err() != nil && !delivered.Load() && !committed:
		t.status, t.message = taskCancelled, taskCancelledMessage
	case ctx.Err() != nil:
		// The work finished first (or its receipt exists): the repetition of the
		// request says what it was.
		t.status = taskCompleted
	default:
		t.status, t.failure = taskCompleted, api.PublicError(err)
	}
}

// snapshot returns the task id of this session; an unknown, expired or
// malformed id is simply absent.
func (r *taskRegistry) snapshot(id string) (taskSnapshot, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(r.clock())
	t, ok := r.tasks[id]
	if !ok || len(id) > taskMaxIDLength {
		return taskSnapshot{}, false
	}
	return taskSnapshot{view: t.view(), request: t.request, failure: t.failure, fault: t.fault}, true
}

// requestCancel asks task id to stop; cooperative, so the status may change
// later or not at all. It reports whether the id is known.
func (r *taskRegistry) requestCancel(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(r.clock())
	t, ok := r.tasks[id]
	if !ok || len(id) > taskMaxIDLength {
		return false
	}
	if t.status == taskWorking && !t.cancelRequested {
		t.cancelRequested = true
		t.cancel()
	}
	return true
}

// declaresTasks reports whether a request's own _meta declares the extension:
// clientCapabilities.extensions holds the extension id as a settings object.
// The session's initialize capabilities are not consulted: a client declares
// support per request.
func declaresTasks(meta map[string]any) bool {
	capabilities, ok := meta[protocol.MetaKeyClientCapabilities].(map[string]any)
	if !ok {
		return false
	}
	extensions, ok := capabilities["extensions"].(map[string]any)
	if !ok {
		return false
	}
	_, ok = extensions[TasksExtension].(map[string]any)
	return ok
}

func taskUnknown() error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown task"}
}

// taskMissingCapability is the answer to a tasks/* request that does not
// declare the extension (-32021), naming what it must declare.
func taskMissingCapability() error {
	return &jsonrpc.Error{Code: protocol.CodeMissingRequiredClientCapabilities, Message: "the Tasks extension must be declared in _meta",
		Data: json.RawMessage(`{"requiredCapabilities":{"extensions":{"` + TasksExtension + `":{}}}}`)}
}

func taskInternal(message string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: message}
}

// rewriteTaskCreation turns the content-free handle a tools/call handler
// returned (structuredContent holding only taskCreatedKey) into the flat
// CreateTaskResult. Only the handle's fixed members pass, the response's _meta
// is kept, and nothing else of the placeholder result survives. It reports
// whether the response was a handle, and an error for a malformed one.
func rewriteTaskCreation(raw json.RawMessage, structured map[string]json.RawMessage) (json.RawMessage, bool, error) {
	handle, found := structured[taskCreatedKey]
	if !found {
		return nil, false, nil
	}
	var view taskView
	decoder := json.NewDecoder(bytes.NewReader(handle))
	decoder.DisallowUnknownFields()
	if len(structured) != 1 || decoder.Decode(&view) != nil || view.TaskID == "" || view.Status != taskWorking {
		return nil, true, domain.NotAvailable("task")
	}
	var original map[string]json.RawMessage
	if json.Unmarshal(raw, &original) != nil {
		return nil, true, domain.NotAvailable("task")
	}
	flat, err := json.Marshal(taskCreated{ResultType: taskResultCreated, taskView: view})
	if err != nil {
		return nil, true, err
	}
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal(flat, &out); err != nil {
		return nil, true, err
	}
	if meta, ok := original["_meta"]; ok {
		out["_meta"] = meta
	}
	flat, err = json.Marshal(out)
	return flat, true, err
}

// startTask makes the quipu_operations call a task when the client declared the
// extension in this request, the operation may be one, and the session has room.
func (s *AuthorizedServer) startTask(req *protocol.CallToolRequest, request json.RawMessage) (taskView, bool) {
	if s.tasks == nil || req == nil || req.Params == nil || !declaresTasks(req.Params.GetMeta()) {
		return taskView{}, false
	}
	parsed, err := api.ParseSoloOperation(request)
	if err != nil || !taskOperations[parsed.Request.Operation] {
		return taskView{}, false
	}
	return s.tasks.create(request)
}

// registerTasks adds the three methods of the extension. The service is used
// only here, to compose how a task runs and how its result is repeated.
func (s *AuthorizedServer) registerTasks(service *api.AuthorizedService) error {
	deliver := func(ctx context.Context, request []byte, sink func(context.Context, []byte) error) error {
		return service.DeliverSoloOperation(api.WithSoloSession(ctx, s.solo), request, sink)
	}
	s.tasks = &taskRegistry{run: deliver, committed: func(ctx context.Context, request []byte) bool {
		// command.status of the canceled command, read-only: terminal means its
		// receipt is recorded and a repetition returns it.
		parsed, err := api.ParseSoloOperation(request)
		if err != nil || parsed.Request.CommandID == "" {
			return false
		}
		status, err := json.Marshal(map[string]any{"version": domain.SoloOperationsVersion, "operation": "command.status", "selector": parsed.Request.Selector,
			"arguments": map[string]any{"target_command_id": parsed.Request.CommandID}})
		if err != nil {
			return false
		}
		var page domain.SoloCommandStatusPage
		err = deliver(ctx, status, func(_ context.Context, payload []byte) error { return json.Unmarshal(payload, &page) })
		return err == nil && page.Progress.Terminal
	}}
	if err := protocol.AddReceivingCustomMethod(s.server, tasksGet, func(ctx context.Context, _ *protocol.ServerSession, params *taskParams) (*taskGetResult, error) {
		if params == nil || !declaresTasks(params.GetMeta()) {
			return nil, taskMissingCapability()
		}
		snap, ok := s.tasks.snapshot(params.TaskID)
		if !ok {
			return nil, taskUnknown()
		}
		result := &taskGetResult{ResultType: taskResultComplete, taskView: snap.view}
		switch {
		case snap.fault:
			result.Error = &taskError{Code: jsonrpc.CodeInternalError, Message: "the task could not be run"}
		case snap.view.Status == taskCompleted:
			// The result is never kept: it is repeated through the fence, and a
			// stored public error of a failed operation is returned the same way.
			ticket, err := s.publications.deferTicket(ctx, func(ctx context.Context, sink func([]byte) error) error {
				if snap.failure != nil {
					return snap.failure
				}
				return s.tasks.run(ctx, snap.request, func(_ context.Context, payload []byte) error { return sink(payload) })
			})
			if err != nil {
				return nil, taskInternal("publication is unavailable")
			}
			placeholder, err := operationsResult(nil, map[string]string{"_quipu_publication": ticket}, nil)
			if err != nil {
				return nil, taskInternal("publication is unavailable")
			}
			if result.Result, err = json.Marshal(placeholder); err != nil {
				return nil, taskInternal("publication is unavailable")
			}
		}
		return result, nil
	}); err != nil {
		return err
	}
	if err := protocol.AddReceivingCustomMethod(s.server, tasksUpdate, func(_ context.Context, _ *protocol.ServerSession, params *taskUpdateParams) (*taskAckResult, error) {
		if params == nil || !declaresTasks(params.GetMeta()) {
			return nil, taskMissingCapability()
		}
		if _, ok := s.tasks.snapshot(params.TaskID); !ok {
			return nil, taskUnknown()
		}
		return &taskAckResult{ResultType: taskResultComplete}, nil
	}); err != nil {
		return err
	}
	return protocol.AddReceivingCustomMethod(s.server, tasksCancel, func(_ context.Context, _ *protocol.ServerSession, params *taskParams) (*taskAckResult, error) {
		if params == nil || !declaresTasks(params.GetMeta()) {
			return nil, taskMissingCapability()
		}
		if !s.tasks.requestCancel(params.TaskID) {
			return nil, taskUnknown()
		}
		return &taskAckResult{ResultType: taskResultComplete}, nil
	})
}
