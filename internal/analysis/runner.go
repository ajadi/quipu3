package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

type Engine struct {
	mu               sync.Mutex
	config           Config
	baseline         Baseline
	baselineIdentity Identity
	executor         Executor
	jobs             map[uint64]context.CancelFunc
	serial           uint64
}

func New(config Config, baseline Baseline, executor Executor) (*Engine, error) {
	if err := validateConfig(config, executor); err != nil {
		return nil, err
	}
	if baseline == nil {
		baseline = Rules{}
	}
	id := baseline.Identity()
	if !identity(id) || id.External {
		return nil, invalid()
	}
	return &Engine{config: cloneConfig(config), baseline: baseline, baselineIdentity: id, executor: executor, jobs: make(map[uint64]context.CancelFunc)}, nil
}

// Configure cancels admitted work and requires a fresh monotonic epoch, even on
// rollback. It preserves running slots until their executors actually stop.
func (e *Engine) Configure(config Config) error {
	if err := validateConfig(config, e.executor); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if config.Epoch <= e.config.Epoch {
		return invalid()
	}
	e.config = cloneConfig(config)
	for _, cancel := range e.jobs {
		cancel()
	}
	return nil
}

// Deliver publishes only inside the original authority fence. There is no raw
// Analyze result API that could bypass final validation. A comparison sink is
// optional and must be synchronous; actual durable storage belongs to its Core
// policy owner. No adapter invocation occurs within the publication fence.
func (e *Engine) Deliver(parent context.Context, request Request, authority Authority, sink func(context.Context, Result) error, comparisonSink func(context.Context, Comparison) error) error {
	if authority == nil || sink == nil || validateRequest(request) != nil {
		return invalid()
	}
	q := cloneRequest(request)
	ctx, cancel := context.WithDeadline(parent, earlier(q.Deadline, time.Now().Add(q.Budget.WallTime)))
	defer cancel()
	e.mu.Lock()
	if len(e.jobs) >= e.config.Concurrent || len(e.jobs) >= q.Budget.Concurrent {
		e.mu.Unlock()
		return domain.Fail("not_available", "analysis concurrency exhausted")
	}
	e.serial++
	job := e.serial
	e.jobs[job] = cancel
	epoch := e.config.Epoch
	fc, ok := e.config.Functions[q.Function]
	if !ok {
		fc = FunctionConfig{Mode: Off}
	}
	e.mu.Unlock()
	defer func() { e.mu.Lock(); delete(e.jobs, job); e.mu.Unlock() }()
	check := func(phase Phase, id Identity) error {
		if err := live(ctx); err != nil {
			return err
		}
		e.mu.Lock()
		current := e.config.Epoch == epoch
		e.mu.Unlock()
		if !current {
			return domain.Fail("not_available", "analysis configuration changed")
		}
		if err := authority.Check(ctx, cloneRequest(q), phase, id); err != nil {
			return denied()
		}
		e.mu.Lock()
		current = e.config.Epoch == epoch
		e.mu.Unlock()
		if !current {
			return domain.Fail("not_available", "analysis configuration changed")
		}
		return live(ctx)
	}
	if err := check(BaselinePhase, e.baselineIdentity); err != nil {
		return err
	}
	baseline, err := e.baseline.Analyze(ctx, cloneRequest(q))
	if err != nil || !validProposal(q, baseline, e.baselineIdentity, Reservation{Tokens: q.Budget.Tokens, CPUTime: q.Budget.CPUTime, RAMBytes: q.Budget.RAMBytes}) {
		return domain.Fail("not_available", "analysis baseline unavailable")
	}
	baseline = cloneProposal(baseline)
	if err := ctx.Err(); err != nil {
		return err
	}
	result := Result{Version: Version, Epoch: epoch, Mode: fc.Mode, Baseline: cloneProposal(baseline), Selected: cloneProposal(baseline), Reserved: baseline.Usage}
	if fc.Mode != Off {
		if fc.Adapter == nil {
			result.Failure = "missing"
		} else {
			for attempt := 0; attempt < fc.Attempts; attempt++ {
				if result.Attempts >= q.Budget.Requests || fc.AttemptTokens > q.Budget.Tokens-result.Reserved.Tokens || fc.AttemptCPU > q.Budget.CPUTime-result.Reserved.CPUTime || fc.AttemptCost > q.Budget.CostUnits-result.Reserved.CostUnits {
					result.Failure = "exhausted"
					break
				}
				if err := check(ProviderPhase, fc.Identity); err != nil {
					return err
				}
				result.Attempts++
				result.Reserved.Tokens += fc.AttemptTokens
				result.Reserved.CPUTime += fc.AttemptCPU
				result.Reserved.CostUnits += fc.AttemptCost
				result.Reserved.PeakRAMBytes = q.Budget.RAMBytes
				reservation := Reservation{fc.AttemptTokens, fc.AttemptCPU, q.Budget.RAMBytes, fc.AttemptCost}
				// Admission may itself wait or revoke authority. Recheck immediately
				// before releasing any data to the provider, not only before Run.
				guard := &guardedAdapter{adapter: fc.Adapter, check: func() error { return check(ProviderPhase, fc.Identity) }, original: q, context: ctx}
				proposal, callErr := e.executor.Run(ctx, guard, cloneRequest(q), reservation)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err := check(ProviderPhase, fc.Identity); err != nil {
					return err
				}
				if callErr != nil {
					result.Failure = "failed"
					var retry Retryable
					if errors.As(callErr, &retry) {
						if retry.RateLimited {
							result.Failure = "rate_limited"
						}
						continue
					}
					break
				}
				if !guard.called || !validProposal(q, proposal, fc.Identity, reservation) {
					result.Failure = "malformed"
					break
				}
				proposal = cloneProposal(proposal)
				result.Optional = &proposal
				result.Failure = ""
				if fc.Mode == Active && proposal.Status == "proposal" {
					result.Selected = cloneProposal(proposal)
				}
				break
			}
		}
	}
	if err := check(BaselinePhase, e.baselineIdentity); err != nil {
		return err
	}
	if !fits(result, q.Budget.OutputBytes) {
		return domain.Fail("not_available", "analysis output exhausted")
	}
	var comparison *Comparison
	if comparisonSink != nil {
		comparison = &Comparison{Request: cloneRequest(q), Result: cloneResult(result)}
		if !fits(comparison, q.Budget.OutputBytes) {
			return domain.Fail("not_available", "analysis comparison exhausted")
		}
	}
	// Epoch is stable through publication. Configure cannot return while an
	// old-epoch synchronous sink is publishing; sinks must not reenter Engine.
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.config.Epoch != epoch || live(ctx) != nil {
		return domain.Fail("not_available", "analysis publication cancelled")
	}
	err = authority.Publish(ctx, cloneRequest(q), cloneComparison(comparison), func(action context.Context) error {
		bounded, cancel := intersectContext(ctx, action)
		defer cancel()
		checkAction := func() error {
			if err := live(ctx); err != nil {
				return err
			}
			return live(bounded)
		}
		if err := checkAction(); err != nil {
			return err
		}
		if comparisonSink != nil {
			if err := comparisonSink(bounded, *cloneComparison(comparison)); err != nil {
				return err
			}
		}
		if err := checkAction(); err != nil {
			return err
		}
		return sink(bounded, cloneResult(result))
	})
	if err != nil {
		return denied()
	}
	return nil
}

// Executor receives this closure instead of the configured raw adapter. A
// trusted executor must execute synchronously at most once and stop before return.
type guardedAdapter struct {
	adapter  Adapter
	check    func() error
	original Request
	context  context.Context
	called   bool
}

func (g *guardedAdapter) Analyze(executor context.Context, _ Request) (Proposal, error) {
	if g.called {
		return Proposal{}, invalid()
	}
	g.called = true
	if err := g.check(); err != nil {
		return Proposal{}, err
	}
	if err := live(g.context); err != nil {
		return Proposal{}, err
	}
	bounded, cancel := intersectContext(g.context, executor)
	defer cancel()
	if err := live(bounded); err != nil {
		return Proposal{}, err
	}
	return g.adapter.Analyze(bounded, cloneRequest(g.original))
}

// Preserve executor/transaction values, but never extend either participant's
// deadline or cancellation. The cancellation registration is stopped on return.
func intersectContext(original, supplied context.Context) (context.Context, context.CancelFunc) {
	deadline, _ := original.Deadline()
	if other, ok := supplied.Deadline(); ok && other.Before(deadline) {
		deadline = other
	}
	bounded, cancel := context.WithDeadline(supplied, deadline)
	stop := context.AfterFunc(original, cancel)
	if original.Err() != nil {
		cancel()
	}
	return bounded, func() { stop(); cancel() }
}

func validateRequest(q Request) error {
	b := q.Budget
	if q.Version != Version || !function(q.Function) || !text(q.OperationID, 128) || !text(q.Principal, 128) || !text(q.Scope, 256) || !text(q.Purpose, 256) || q.GrantRevision <= 0 || q.Deadline.IsZero() || !time.Now().Before(q.Deadline) || len(q.Sources) == 0 || len(q.Sources) > MaxSources {
		return invalid()
	}
	if b.Requests < 1 || b.Requests > MaxRequests || b.Concurrent < 1 || b.Concurrent > MaxConcurrency || b.InputBytes < 1 || b.InputBytes > MaxInputBytes || b.OutputBytes < 1 || b.OutputBytes > MaxOutputBytes || b.Tokens < 1 || b.Tokens > MaxTokens || b.WallTime <= 0 || b.WallTime > MaxDuration || b.CPUTime <= 0 || b.CPUTime > MaxDuration || b.RAMBytes < 1 || b.RAMBytes > MaxRAMBytes || b.CostUnits < 0 || b.CostUnits > MaxCostUnits {
		return invalid()
	}
	if b.CostUnits == 0 {
		if b.CostCurrency != "" || b.CostVersion != "" {
			return invalid()
		}
	} else if b.CostVersion != "micro/v1" || len(b.CostCurrency) != 3 || strings.Trim(b.CostCurrency, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return invalid()
	}
	seen := make(map[string]bool)
	contentBytes := 0
	for _, s := range q.Sources {
		if !text(s.ID, 128) || s.Revision <= 0 || !text(s.Language, 32) || len(s.Content) > b.InputBytes-contentBytes || !utf8.ValidString(s.Content) || seen[s.ID] {
			return invalid()
		}
		seen[s.ID] = true
		contentBytes += len(s.Content)
	}
	if !fits(q, b.InputBytes) {
		return invalid()
	}
	return nil
}

func validateConfig(c Config, executor Executor) error {
	if c.Epoch <= 0 || c.Concurrent < 1 || c.Concurrent > MaxConcurrency || len(c.Functions) > 6 {
		return invalid()
	}
	for f, v := range c.Functions {
		if !function(f) || (v.Mode != Off && v.Mode != Shadow && v.Mode != Active) {
			return invalid()
		}
		if v.Adapter == nil {
			if v.Mode == Active {
				return invalid()
			}
			continue
		}
		if executor == nil || !identity(v.Identity) || v.Attempts < 1 || v.Attempts > MaxRequests || v.AttemptTokens < 1 || v.AttemptTokens > MaxTokens || v.AttemptCPU <= 0 || v.AttemptCPU > MaxDuration || v.AttemptCost < 0 || v.AttemptCost > MaxCostUnits {
			return invalid()
		}
		if v.Mode == Active {
			a := v.Activation
			if a == nil || a.Function != f || a.Identity != v.Identity || !text(a.CriteriaVersion, 128) || !text(a.ReceiptID, 128) {
				return invalid()
			}
		}
	}
	return nil
}

func validProposal(q Request, p Proposal, id Identity, r Reservation) bool {
	if p.Version != Version || p.Function != q.Function || p.Identity != id || (p.Status != "proposal" && p.Status != "abstain") || len(p.Evidence) > MaxSources || len(p.Order) > MaxSources || len(p.Class) > 32 || !identity(p.Identity) || p.Usage.Tokens < 0 || p.Usage.Tokens > r.Tokens || p.Usage.CPUTime < 0 || p.Usage.CPUTime > r.CPUTime || p.Usage.PeakRAMBytes < 0 || p.Usage.PeakRAMBytes > r.RAMBytes || p.Usage.CostUnits < 0 || p.Usage.CostUnits > r.CostUnits {
		return false
	}
	refs := make(map[Reference]bool)
	for _, s := range q.Sources {
		refs[Reference{s.ID, s.Revision}] = true
	}
	validRefs := func(list []Reference) bool {
		seen := make(map[Reference]bool)
		for _, ref := range list {
			if !text(ref.ID, 128) || ref.Revision <= 0 || !refs[ref] || seen[ref] {
				return false
			}
			seen[ref] = true
		}
		return true
	}
	if !validRefs(p.Evidence) || !validRefs(p.Order) || !fits(p, q.Budget.OutputBytes) {
		return false
	}
	if p.Status == "abstain" {
		return p.Class == "" && len(p.Order) == 0
	}
	if q.Function == Rerank {
		return p.Class == "" && len(p.Order) == len(q.Sources) && len(p.Evidence) == len(q.Sources)
	}
	if len(p.Order) != 0 || len(p.Evidence) == 0 {
		return false
	}
	classes := map[Function]string{Conflict: "duplicate contradiction new", Admission: "write ignore review", Information: "event state memory knowledge", Durability: "transient durable", Applicability: "applicable inapplicable"}
	for _, class := range strings.Fields(classes[q.Function]) {
		if p.Class == class {
			return true
		}
	}
	return false
}

func function(f Function) bool {
	return f == Conflict || f == Admission || f == Information || f == Durability || f == Applicability || f == Rerank
}
func identity(i Identity) bool {
	return text(i.Provider, 128) && text(i.Model, 128) && text(i.Export, 128) && text(i.Configuration, 128)
}
func text(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func fits(v any, limit int) bool { b, err := json.Marshal(v); return err == nil && len(b) <= limit }
func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func invalid() error { return domain.Invalid("invalid bounded analysis envelope or composition") }
func denied() error {
	return domain.Fail("policy_rejected", "analysis authority or publication rejected")
}
func cloneRequest(q Request) Request { q.Sources = append([]Source(nil), q.Sources...); return q }
func cloneProposal(p Proposal) Proposal {
	if p.Evidence != nil {
		refs := make([]Reference, len(p.Evidence))
		copy(refs, p.Evidence)
		p.Evidence = refs
	}
	if p.Order != nil {
		refs := make([]Reference, len(p.Order))
		copy(refs, p.Order)
		p.Order = refs
	}
	return p
}

func live(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); !ok || !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}
func cloneResult(r Result) Result {
	r.Selected = cloneProposal(r.Selected)
	r.Baseline = cloneProposal(r.Baseline)
	if r.Optional != nil {
		p := cloneProposal(*r.Optional)
		r.Optional = &p
	}
	return r
}
func cloneComparison(c *Comparison) *Comparison {
	if c == nil {
		return nil
	}
	return &Comparison{cloneRequest(c.Request), cloneResult(c.Result)}
}
func cloneConfig(c Config) Config {
	out := c
	out.Functions = make(map[Function]FunctionConfig, len(c.Functions))
	for f, v := range c.Functions {
		if v.Activation != nil {
			a := *v.Activation
			v.Activation = &a
		}
		out.Functions[f] = v
	}
	return out
}
