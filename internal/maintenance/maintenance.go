// Package maintenance defines the bounded, process-local Core maintenance queue.
// A queue row is never an executable capability: trusted composition registers
// exact handler versions separately, and no handler is installed by default.
package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// ErrDependencyChanged means the stored dependency token can never run under
// this handler version. Other validation errors are treated as temporary
// unavailability, so an outage cannot silently discard admitted work.
var ErrDependencyChanged = errors.New("maintenance dependency changed")

const (
	MaxInputBytes  = 32 * 1024
	MaxResultBytes = 32 * 1024
	LeaseDuration  = 90 * time.Second
	RunDuration    = 30 * time.Second
)

type Source struct {
	Kind     string `json:"kind"` // atom, evidence, assertion, temporal, knowledge
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type Request struct {
	Selector        *scopepolicy.Selector `json:"selector"`
	Scopes          []string              `json:"scopes"`
	Handler         string                `json:"handler"`
	HandlerVersion  int                   `json:"handler_version"`
	IdempotencyKey  string                `json:"idempotency_key"`
	Sources         []Source              `json:"sources"`
	DependencyToken string                `json:"dependency_token"`
	Input           json.RawMessage       `json:"input"`
	Priority        int                   `json:"priority"`
}

type Receipt struct {
	JobID    string `json:"job_id"`
	State    string `json:"state"`
	Attempts int    `json:"attempts"`
}

type Result struct {
	Receipt
	Result       json.RawMessage `json:"result,omitempty"`
	TerminalCode string          `json:"terminal_code,omitempty"`
}

type Stats struct {
	Pending   int `json:"pending"`
	Running   int `json:"running"`
	Succeeded int `json:"succeeded"`
	Cancelled int `json:"cancelled"`
	Failed    int `json:"failed"`
}

type Work struct {
	JobID           string
	LeaseToken      string
	Principal       string
	Handler         string
	HandlerVersion  int
	DependencyToken string
	Scopes          []string
	Input           json.RawMessage
}

// Handler computation cannot mutate Core through this interface. Validate is a
// cheap local configuration/revision check; it must not call a model, network,
// or the repository, because it runs under a short authority transaction.
// It returns ErrDependencyChanged for a permanently stale token and any other
// error for temporary unavailability.
type Handler interface {
	Validate(context.Context, string) error
	Run(context.Context, json.RawMessage) (json.RawMessage, error)
}

type Capability struct {
	Name      string
	Version   int
	Scopes    []string // explicit maximum; empty never means wildcard
	ExpiresAt time.Time
	Handler   Handler
}

type Registry struct {
	mu      sync.RWMutex
	entries map[string]Capability
}

func NewRegistry() *Registry { return &Registry{entries: make(map[string]Capability)} }

func key(name string, version int) string { return name + "/" + strconv.Itoa(version) }

func (r *Registry) Register(c Capability) error {
	if r == nil || !scopepolicy.Text(c.Name) || len(c.Name) > 128 || c.Version < 1 || c.Version > 65535 ||
		c.Handler == nil || c.ExpiresAt.IsZero() || len(c.Scopes) == 0 || len(c.Scopes) > 256 {
		return domain.Invalid("invalid maintenance capability")
	}
	seen := map[string]bool{}
	for _, scope := range c.Scopes {
		if !scopepolicy.ScopeID(scope) || seen[scope] {
			return domain.Invalid("invalid maintenance capability scopes")
		}
		seen[scope] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = make(map[string]Capability)
	}
	if _, exists := r.entries[key(c.Name, c.Version)]; exists {
		return domain.Fail("conflict", "maintenance handler version already registered")
	}
	c.Scopes = slices.Clone(c.Scopes)
	r.entries[key(c.Name, c.Version)] = c
	return nil
}

func (r *Registry) Revoke(name string, version int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.entries, key(name, version))
	r.mu.Unlock()
}

func (r *Registry) Live(name string, version int, scopes []string, at time.Time) (Capability, bool) {
	if r == nil {
		return Capability{}, false
	}
	r.mu.RLock()
	c, ok := r.entries[key(name, version)]
	r.mu.RUnlock()
	if !ok || !at.Before(c.ExpiresAt) {
		return Capability{}, false
	}
	for _, scope := range scopes {
		if !slices.Contains(c.Scopes, scope) {
			return Capability{}, false
		}
	}
	return c, true
}
