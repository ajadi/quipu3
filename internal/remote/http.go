// Package remote exposes bounded, grant-bound HTTP operations. It never derives
// owner authority from a request and never queues protected response bodies.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/mcp"
	"github.com/ajadi/quipu3/internal/notesemantic"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	Version        = "remote-client/v1"
	MaxBody        = 256 << 10
	MaxConcurrent  = 16
	MaxPerGrant    = 4
	RequestTimeout = 10 * time.Second
)

type Config struct {
	Project                  string
	Host                     string
	Origin                   string
	AllowInsecureLoopback    bool
	ReportedNotes            bool
	KnowledgeAuditEvaluation bool
	// NotesSemantic optionally adds the RAM-only semantic fill to reported-note
	// search. Nil keeps note search exact-then-lexical.
	NotesSemantic NotesSemantic
}

// NotesSemantic is the semantic stage plus its current search diagnostics.
type NotesSemantic interface {
	api.NotesSemantic
	Diagnostics() notesemantic.Diagnostics
}

type Handler struct {
	repo   api.ClientRepository
	policy api.WritePolicy
	config Config
	// skills is the shared guide skill by client kind (reported notes only).
	skills map[string]*mcp.Skill
	mu     sync.Mutex
	active map[string]*grantTurn
	slots  chan struct{}
}

// grantTurn serializes one grant's requests: turn holds the single executing
// request and holders counts executing plus waiting requests.
type grantTurn struct {
	turn    chan struct{}
	holders int
}

type credential string

func (c credential) Credential(context.Context) (string, error) { return string(c), nil }

func New(repo api.ClientRepository, policy api.WritePolicy, config Config) (*Handler, error) {
	if repo == nil || !strings.HasPrefix(config.Project, "project:") || config.Project == "project:" || config.Host == "" || strings.ContainsAny(config.Host, "/\\ \r\n") {
		return nil, domain.Invalid("remote repository, project and exact allowed host are required")
	}
	if config.KnowledgeAuditEvaluation {
		host, _, _ := net.SplitHostPort(config.Host)
		if !config.ReportedNotes || !net.ParseIP(host).IsLoopback() {
			return nil, domain.Invalid("Knowledge audit evaluation requires a local loopback reported-notes host")
		}
	}
	h := &Handler{repo: repo, policy: policy, config: config, active: map[string]*grantTurn{}, slots: make(chan struct{}, MaxConcurrent)}
	if config.ReportedNotes {
		skills, err := sharedSkills(config.Project)
		if err != nil {
			return nil, err
		}
		h.skills = skills
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != h.config.Host || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != h.config.Origin {
		http.Error(w, "origin or host rejected", http.StatusForbidden)
		return
	}
	if r.TLS == nil {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if !h.config.AllowInsecureLoopback || err != nil || !net.ParseIP(host).IsLoopback() {
			http.Error(w, "TLS required", http.StatusForbidden)
			return
		}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method unsupported", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/v1/context" && r.URL.Path != "/v1/context/resume" && r.URL.Path != "/v1/intake" && r.URL.Path != "/v1/read" && r.URL.Path != "/v1/capabilities" && r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/mcp" && (r.Header.Get("Mcp-Session-Id") != "" || r.Header.Get("Last-Event-ID") != "") {
		http.Error(w, "sessions and replay unsupported", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
		return
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || strings.ContainsAny(strings.TrimPrefix(auth[0], "Bearer "), " \r\n\t") {
		authenticationRejected(w)
		return
	}
	token := strings.TrimPrefix(auth[0], "Bearer ")
	ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
	defer cancel()
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "request capacity reached", http.StatusTooManyRequests)
		return
	}
	newClient := api.NewClient
	if h.config.ReportedNotes {
		newClient = api.NewReportedNotesClient
	}
	client, err := newClient(h.repo, credential(token), h.policy)
	if err != nil {
		h.failure(w, err)
		return
	}
	if h.config.ReportedNotes && h.config.NotesSemantic != nil {
		client.UseNotesSemantic(h.config.NotesSemantic)
	}
	// Every remote profile has read authority; intake/result/state remain separate
	// durable grants, checked again by ClientService.Intake before admission.
	access, err := client.PrepareRead(ctx, h.config.Project)
	if err != nil {
		authenticationRejected(w)
		return
	}
	// Bound state is indexed by grant ID, never by the credential secret. Only
	// authenticated live requests enter the map. One request per grant executes;
	// at most MaxPerGrant-1 more wait for its turn within their own request
	// context. The entry is removed when its last holder leaves, so no idle
	// sessions are retained.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		authenticationRejected(w)
		return
	}
	h.mu.Lock()
	gate := h.active[parts[1]]
	if gate == nil && len(h.active) >= MaxConcurrent || gate != nil && gate.holders >= MaxPerGrant {
		h.mu.Unlock()
		capacityReached(w)
		return
	}
	if gate == nil {
		gate = &grantTurn{turn: make(chan struct{}, 1)}
		h.active[parts[1]] = gate
	}
	gate.holders++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		gate.holders--
		if gate.holders == 0 {
			delete(h.active, parts[1])
		}
		h.mu.Unlock()
	}()
	waited := false
	select {
	case gate.turn <- struct{}{}:
	default:
		waited = true
		select {
		case gate.turn <- struct{}{}:
		case <-ctx.Done():
			capacityReached(w)
			return
		}
	}
	defer func() { <-gate.turn }()
	// A request that waited is authenticated again before any work, so a grant
	// revoked, expired or descoped while it was queued is refused; a wait that
	// ran out its own deadline is refused as capacity, never as rejection.
	if waited {
		if ctx.Err() != nil {
			capacityReached(w)
			return
		}
		if access, err = client.PrepareRead(ctx, h.config.Project); err != nil {
			if ctx.Err() != nil {
				capacityReached(w)
				return
			}
			authenticationRejected(w)
			return
		}
	}
	reader := http.MaxBytesReader(w, r.Body, MaxBody)
	defer reader.Close()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	// Never unwrap a buffering middleware to flush only its inner writer.
	// Protected Write and Flush must execute on the same publication layer.
	if _, ok := w.(interface{ FlushError() error }); !ok {
		if _, ok := w.(http.Flusher); !ok {
			h.failure(w, domain.NotAvailable("direct HTTP publication writer"))
			return
		}
	}
	if err := controller.SetReadDeadline(deadline); err != nil {
		h.failure(w, domain.NotAvailable("bounded HTTP connection"))
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	if err := controller.SetWriteDeadline(deadline); err != nil {
		h.failure(w, domain.NotAvailable("bounded HTTP connection"))
		return
	}
	defer controller.SetWriteDeadline(time.Time{})
	raw, err := io.ReadAll(reader)
	if err != nil {
		http.Error(w, "request body exceeds bounds", http.StatusRequestEntityTooLarge)
		return
	}
	attempted := false
	publish := func(work context.Context, payload []byte) error {
		if attempted {
			return domain.Invalid("response already attempted")
		}
		deadline, ok := work.Deadline()
		if !ok || work.Err() != nil || !time.Now().Before(deadline) {
			return domain.Fail("canceled", "publication deadline expired")
		}
		controller := http.NewResponseController(w)
		if err := controller.SetWriteDeadline(deadline); err != nil {
			return err
		}
		requestDeadline, _ := ctx.Deadline()
		defer controller.SetWriteDeadline(requestDeadline)
		attempted = true
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(payload); err != nil {
			return err
		}
		return flush(w)
	}
	switch r.URL.Path {
	case "/v1/capabilities":
		var request struct {
			Version string `json:"version"`
		}
		err = decode(raw, &request)
		if err == nil && request.Version != Version {
			err = domain.Invalid("unsupported remote version")
		}
		if err == nil {
			// Capabilities describe protocol support, never grant extra authority.
			continuation := map[string]any{"status": "unavailable"}
			if _, ok := h.repo.(api.ClientWorkingContextRepository); ok {
				continuation = map[string]any{"status": "supported", "version": retrieval.WorkingContextVersion, "existing_recipe_required": true}
			}
			// Result/state admission still requires separate action grants and
			// does not establish acceptance, CAS or observed outcome truth.
			metadata := map[string]any{
				"version": Version, "client_tools": mcp.ClientToolsVersion,
				"capabilities": map[string]any{
					"context_packet":           map[string]any{"status": "supported", "version": retrieval.ContextPacketVersion},
					"working_context_resume":   continuation,
					"working_context_revision": map[string]any{"status": "unavailable"},
					"worker_execution":         map[string]any{"status": "unavailable"},
					"translation":              map[string]any{"status": "unavailable"},
					"result_state_intake":      map[string]any{"status": "partial", "envelopes": []string{"worker.result/1", "state.change/1"}, "separate_action_grants_required": true},
				},
			}
			if h.config.ReportedNotes {
				metadata["project"] = h.config.Project
				var disabled *notesemantic.Index
				diagnostics := disabled.Diagnostics()
				if h.config.NotesSemantic != nil {
					diagnostics = h.config.NotesSemantic.Diagnostics()
				}
				metadata["reported_notes"] = map[string]any{
					"version": "memory.query/v1", "scope": "grant-owner-project", "knowledge_acceptance": false,
					"semantic": diagnostics.Status, "semantic_diagnostics": diagnostics,
				}
				// SOLO-07, owner decision 2026-11-14: the Solo shared host captures
				// only what a client explicitly writes, for every client kind. It
				// never pushes context: a client sees changes only when it calls a
				// read again, and text already delivered cannot be recalled.
				// Additive members; existing ones keep their bytes.
				metadata["capture"] = map[string]any{"profile": "explicit", "automatic": "unavailable", "mixed": "unavailable"}
				metadata["context_freshness"] = map[string]any{"refresh": "client_call", "refresh_calls": []string{"quipu_notes_search", "quipu_search", "quipu_prime", "quipu_resume"}, "continuous": false, "delivered_text_recall": false}
			}
			payload, marshalErr := json.Marshal(metadata)
			err = marshalErr
			if err == nil {
				err = publish(ctx, payload)
			}
		}
	case "/mcp":
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			h.failure(w, domain.Invalid("one MCP JSON object is required; batches unsupported"))
			return
		}
		request := r.Clone(ctx)
		request.Body = io.NopCloser(bytes.NewReader(raw))
		if h.config.ReportedNotes {
			// The skill follows from the grant authenticated above; choosing
			// it reads nothing more.
			mcp.ServeNotesClientHTTP(w, request, client, h.config.Project, h.skill(access), h.config.KnowledgeAuditEvaluation)
		} else {
			mcp.ServeClientHTTP(w, request, client, h.config.Project)
		}
		return
	case "/v1/context":
		var request struct {
			Version string                   `json:"version"`
			Entry   contextpolicy.Entry      `json:"entry"`
			Profile retrieval.ContextProfile `json:"profile"`
		}
		if err = decode(raw, &request); err == nil && request.Version != Version {
			err = domain.Invalid("unsupported remote version")
		}
		if err == nil {
			err = client.DeliverContextPacket(ctx, h.config.Project, request.Entry, request.Profile, publish)
		}
	case "/v1/read":
		var request struct {
			Version string            `json:"version"`
			Query   scopepolicy.Query `json:"query"`
		}
		if err = decode(raw, &request); err == nil && request.Version != Version {
			err = domain.Invalid("unsupported remote version")
		}
		if err == nil {
			err = client.DeliverRead(ctx, h.config.Project, request.Query, func(payload []byte, deadline time.Time) error {
				work, stop := context.WithDeadline(ctx, deadline)
				defer stop()
				return publish(work, payload)
			})
		}
	case "/v1/context/resume":
		var request struct {
			Version string                         `json:"version"`
			Resume  retrieval.WorkingContextResume `json:"resume"`
		}
		if err = decode(raw, &request); err == nil && request.Version != Version {
			err = domain.Invalid("unsupported remote version")
		}
		if err == nil {
			err = client.DeliverWorkingContext(ctx, h.config.Project, request.Resume, publish)
		}
	case "/v1/intake":
		var receipt any
		receipt, err = client.Intake(ctx, raw)
		if err == nil {
			// Receipt contains identifiers/status only, never admitted event content.
			payload, marshalErr := json.Marshal(map[string]any{"version": Version, "receipt": receipt})
			err = marshalErr
			if err == nil {
				err = publish(ctx, payload)
			}
		}
	}
	if err != nil && !attempted {
		h.failure(w, err)
	}
}

func authenticationRejected(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "client authentication rejected", http.StatusUnauthorized)
}

func capacityReached(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "request capacity reached", http.StatusTooManyRequests)
}

func flush(w http.ResponseWriter) error {
	if flusher, ok := w.(interface{ FlushError() error }); ok {
		return flusher.FlushError()
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
		return nil
	}
	return domain.NotAvailable("direct HTTP publication writer")
}

func decode(raw []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return domain.Invalid("invalid remote arguments")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return domain.Invalid("one JSON request is required")
	}
	return nil
}

func (h *Handler) failure(w http.ResponseWriter, err error) {
	public := api.PublicError(err)
	status := http.StatusBadRequest
	if public.Code == "policy_rejected" {
		status = http.StatusForbidden
	}
	if public.Code == "not_available" {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": public})
}
