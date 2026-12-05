package consolidation

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Trigger is trusted process configuration, never an executable request option.
// Its zero value is disabled. Neither construction nor a tick starts a worker.
type Trigger struct {
	Enabled               bool
	ID                    string
	Handler               HandlerRef
	ConfigurationRevision string
	Selector              *scopepolicy.Selector
	Interval              time.Duration
	MaxSources            int
}

func ValidateTrigger(c Trigger) error {
	if !c.Enabled {
		return nil
	}
	if !identifierPattern.MatchString(c.ID) || !identifierPattern.MatchString(c.Handler.ID) || c.Handler.Version < 1 || c.Handler.Version > 65535 || !identifierPattern.MatchString(c.ConfigurationRevision) || c.Selector == nil || c.Interval < time.Second || c.Interval > 24*time.Hour || c.MaxSources < 1 || c.MaxSources > 32 {
		return domain.Invalid("invalid bounded consolidation trigger")
	}
	return nil
}

// TickFunction atomically admits one bounded group or returns no receipt. The
// cursor is process-local; restart replays exact identities through durable plans.
type TickFunction func(context.Context, Trigger, int64) (Receipt, int64, error)

type Scheduler struct {
	config  Trigger
	tick    TickFunction
	mu      sync.Mutex
	cursor  int64
	running atomic.Bool
}

func NewScheduler(c Trigger, tick TickFunction) (*Scheduler, error) {
	if err := ValidateTrigger(c); err != nil {
		return nil, err
	}
	if c.Enabled && tick == nil {
		return nil, domain.Invalid("consolidation trigger requires admission")
	}
	if c.Selector != nil {
		copy := *c.Selector
		copy.RelatedScopes = slices.Clone(copy.RelatedScopes)
		c.Selector = &copy
	}
	return &Scheduler{config: c, tick: tick}, nil
}

func (s *Scheduler) Tick(parent context.Context) (Receipt, error) {
	var zero Receipt
	if s == nil {
		return zero, domain.Invalid("consolidation scheduler required")
	}
	if !s.config.Enabled {
		return zero, parent.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, maintenance.RunDuration)
	defer cancel()
	c := s.config
	selector := *c.Selector
	selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	c.Selector = &selector
	r, next, err := s.tick(ctx, c, s.cursor)
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if next < s.cursor {
		return zero, domain.Invalid("consolidation cursor regressed")
	}
	s.cursor = next
	return r, nil
}

// Run is an explicitly started, cancelable timer. Failure stops it rather than
// spinning; persisted jobs retain the shared maintenance retry/lease semantics.
func (s *Scheduler) Run(ctx context.Context) error {
	if s == nil {
		return domain.Invalid("consolidation scheduler required")
	}
	if !s.config.Enabled {
		return ctx.Err()
	}
	if !s.running.CompareAndSwap(false, true) {
		return domain.Fail("conflict", "consolidation timer already running")
	}
	defer s.running.Store(false)
	timer := time.NewTicker(s.config.Interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if _, err := s.Tick(ctx); err != nil {
				return err
			}
		}
	}
}
