// Package analysis defines a bounded proposal boundary. It supplies no identity,
// store mutation, model loader, transport, credentials or lifecycle authority.
package analysis

import (
	"context"
	"time"
)

const Version = 1

type Function string

const (
	Conflict      Function = "conflict"
	Admission     Function = "admission"
	Information   Function = "information"
	Durability    Function = "durability"
	Applicability Function = "applicability"
	Rerank        Function = "rerank"
)

type Mode string

const (
	Off    Mode = "off"
	Shadow Mode = "shadow"
	Active Mode = "active"
)

// Hard ceilings apply to the entire versioned JSON envelope, not just content.
const (
	MaxSources           = 64
	MaxInputBytes        = 256 << 10
	MaxOutputBytes       = 64 << 10
	MaxTokens            = 256 << 10
	MaxRequests          = 4
	MaxConcurrency       = 8
	MaxRAMBytes    int64 = 1 << 30
	MaxCostUnits   int64 = 1_000_000
	MaxDuration          = 30 * time.Second
)

type Source struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Language string `json:"language"`
	Content  string `json:"content"`
}

type Reference struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type Budget struct {
	Requests     int           `json:"requests"`
	InputBytes   int           `json:"input_bytes"`
	OutputBytes  int           `json:"output_bytes"`
	Tokens       int           `json:"tokens"`
	Concurrent   int           `json:"concurrent"`
	WallTime     time.Duration `json:"wall_time"`
	CPUTime      time.Duration `json:"cpu_time"`
	RAMBytes     int64         `json:"ram_bytes"`
	CostUnits    int64         `json:"cost_units"`
	CostCurrency string        `json:"cost_currency,omitempty"`
	CostVersion  string        `json:"cost_version,omitempty"` // micro/v1: 10^-6 currency units
}

type Request struct {
	Version       int       `json:"version"`
	OperationID   string    `json:"operation_id"`
	Function      Function  `json:"function"`
	Principal     string    `json:"principal"`
	Scope         string    `json:"scope"`
	GrantRevision int64     `json:"grant_revision"`
	Purpose       string    `json:"purpose"`
	Deadline      time.Time `json:"deadline"`
	Sources       []Source  `json:"sources"`
	Budget        Budget    `json:"budget"`
}

type Identity struct {
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	Export        string `json:"export"`
	Configuration string `json:"configuration"`
	External      bool   `json:"external"`
}

// Activation is trusted composition's measured owning-task acceptance receipt,
// not a request field. Configuration rollback still uses a new monotonic epoch.
type Activation struct {
	Function        Function
	Identity        Identity
	CriteriaVersion string
	ReceiptID       string
}

type FunctionConfig struct {
	Mode     Mode
	Adapter  Adapter
	Identity Identity
	Attempts int
	// Each attempt reserves the worst-case tokens, CPU and cost in advance;
	// reservations are never refunded, including errors and cancellation.
	AttemptTokens int
	AttemptCPU    time.Duration
	AttemptCost   int64
	Activation    *Activation
}

type Config struct {
	Epoch      int64
	Concurrent int
	Functions  map[Function]FunctionConfig
}

type Usage struct {
	Tokens       int           `json:"tokens"`
	CPUTime      time.Duration `json:"cpu_time"`
	PeakRAMBytes int64         `json:"peak_ram_bytes"`
	CostUnits    int64         `json:"cost_units"`
}

// Proposal only permits fixed enums and exact source references. There is no
// free-form provider diagnostic or confidence field that could acquire authority.
type Proposal struct {
	Version  int         `json:"version"`
	Function Function    `json:"function"`
	Status   string      `json:"status"` // proposal or abstain
	Class    string      `json:"class,omitempty"`
	Evidence []Reference `json:"evidence"`
	Order    []Reference `json:"order,omitempty"`
	Identity Identity    `json:"identity"`
	Usage    Usage       `json:"usage"`
}

type Result struct {
	Version  int       `json:"version"`
	Epoch    int64     `json:"epoch"`
	Mode     Mode      `json:"mode"`
	Selected Proposal  `json:"selected"`
	Baseline Proposal  `json:"baseline"`
	Optional *Proposal `json:"optional,omitempty"`
	Failure  string    `json:"failure,omitempty"`
	Attempts int       `json:"attempts"`
	Reserved Usage     `json:"reserved"`
}

type Comparison struct {
	Request Request `json:"request"`
	Result  Result  `json:"result"`
}

type Phase string

const (
	BaselinePhase Phase = "baseline"
	ProviderPhase Phase = "provider"
)

// Authority is an opaque original-access handle created by trusted Core
// composition. Check binds authenticated identity, scope/grant revision and all
// exact source revisions, checking current membership and both endpoints as
// applicable. ProviderPhase additionally checks purpose/provider/data disclosure
// permission before EVERY external invocation (read permission is insufficient).
// Any nonzero cost reservation additionally requires a current explicit spending
// grant binding provider, currency, cap and validity/expiry; phase permission or
// an ordinary disclosure/read grant never substitutes for financial authority.
// Publish rechecks the same original authority under its serialization fence;
// if comparison != nil it MUST also apply WritePolicy to the whole comparison
// before the synchronous callback. It must never hold a write transaction while
// executing an analyzer. The callback may not reenter Authority or Engine.
type Authority interface {
	Check(context.Context, Request, Phase, Identity) error
	Publish(context.Context, Request, *Comparison, func(context.Context) error) error
}

type Adapter interface {
	Analyze(context.Context, Request) (Proposal, error)
}

type Baseline interface {
	Identity() Identity
	Analyze(context.Context, Request) (Proposal, error)
}

type Reservation struct {
	Tokens    int
	CPUTime   time.Duration
	RAMBytes  int64
	CostUnits int64
}

// Executor is a mandatory TRUSTED resource enforcement boundary for adapters.
// Run must reject an unenforceable reservation BEFORE adapter execution and
// enforce CPU/RAM, output/token/cost caps and context cancellation with bounded
// shutdown. It must not return until execution has stopped and resources are
// released. It MUST replace adapter self-reported Proposal.Usage with its trusted
// measured/accounted receipt (including input/output tokens and monetary cost).
// A model's self-reported Usage is not enforcement. There is deliberately
// no built-in direct-call executor: future concrete adapters own actual resource
// isolation. Engine retains its concurrency slot until Run really returns.
type Executor interface {
	Run(context.Context, Adapter, Request, Reservation) (Proposal, error)
}

// Retryable carries no content-bearing diagnostic; all other errors fall back
// immediately. Errors never leave this boundary as raw provider text.
type Retryable struct{ RateLimited bool }

func (Retryable) Error() string { return "analyzer retryable failure" }
