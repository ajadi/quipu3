package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// One standard cancellation tree belongs to an attempt, including its final
// writer. Issued expiry is private monotone state, not Context.Deadline.
type soloIntegrityCancellation struct {
	mu         sync.Mutex
	ctx        context.Context
	caller     context.Context
	cancel     context.CancelCauseFunc
	clock      *soloIntegrityClock
	expires    time.Time
	cause      error
	timer      *time.Timer
	wakes      sync.WaitGroup
	generation uint64
	ended      bool
	retryable  bool
}

type soloIntegrityCancellationKey struct{}

func newSoloIntegrityCancellation(caller context.Context, clock *soloIntegrityClock, expires time.Time) *soloIntegrityCancellation {
	c := &soloIntegrityCancellation{caller: caller, clock: clock, expires: expires, cause: errors.New("internal integrity attempt expiry"), retryable: true}
	base, cancel := context.WithCancelCause(caller)
	c.cancel = cancel
	c.ctx = context.WithValue(base, soloIntegrityCancellationKey{}, c)
	c.mu.Lock()
	c.schedule(clock.until(expires))
	c.mu.Unlock()
	return c
}

// Called under mu. A wake owns no Store/native resources.
func (c *soloIntegrityCancellation) schedule(remaining time.Duration) {
	c.generation++
	generation := c.generation
	c.wakes.Add(1)
	c.timer = time.AfterFunc(max(remaining, 0), func() {
		defer c.wakes.Done()
		c.mu.Lock()
		if c.ended || generation != c.generation {
			c.mu.Unlock()
			return
		}
		remaining := c.clock.until(c.expires)
		if remaining > 0 {
			c.schedule(remaining)
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
		c.cancel(c.cause)
	})
}

func (c *soloIntegrityCancellation) narrow(expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || !expires.Before(c.expires) || c.ctx.Err() != nil {
		return
	}
	c.expires = expires
	// A callback already running rechecks the current minimum under mu.
	if c.timer.Stop() {
		c.wakes.Done()
	}
	c.schedule(c.clock.until(expires))
}

func (c *soloIntegrityCancellation) expired() bool {
	c.mu.Lock()
	expired := !c.clock.now().Before(c.expires)
	ended := c.ended
	c.mu.Unlock()
	if expired && !ended {
		c.cancel(c.cause)
	}
	return expired
}

func (c *soloIntegrityCancellation) canRetry() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.retryable && !c.ended
}

func (c *soloIntegrityCancellation) committed() {
	c.mu.Lock()
	c.retryable = false
	c.mu.Unlock()
}

func (c *soloIntegrityCancellation) close() {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return
	}
	c.ended = true
	if c.timer.Stop() {
		c.wakes.Done()
	}
	c.mu.Unlock()
	c.cancel(context.Canceled)
	c.wakes.Wait()
}

// The actual failed work context is essential: an explicitly cancelled child
// has a different Cause even if its unit subsequently expires.
func soloIntegrityWorkError(work context.Context, err error) error {
	if err == nil {
		return nil
	}
	c, _ := work.Value(soloIntegrityCancellationKey{}).(*soloIntegrityCancellation)
	if c == nil {
		return err
	}
	if callerErr := leaseParentError(c.caller); callerErr != nil {
		return callerErr
	}
	c.mu.Lock()
	retryable := c.retryable && !c.ended
	c.mu.Unlock()
	if !soloIntegrityCancellationOnly(err) {
		return err
	}
	if !retryable || !c.expired() || context.Cause(work) != c.cause {
		return &soloIntegrityTerminalWorkError{err}
	}
	return &soloIntegrityLapseError{expired: domain.Fail("policy_rejected", "authorization lease expired before commit acknowledgement")}
}

type soloIntegrityTerminalWorkError struct{ err error }

func (e *soloIntegrityTerminalWorkError) Error() string { return e.err.Error() }
func (e *soloIntegrityTerminalWorkError) Unwrap() error { return e.err }

func soloIntegrityCancellationOnly(err error) bool {
	if _, terminal := err.(*soloIntegrityTerminalWorkError); terminal {
		return false
	}
	if soloIntegrityLapsed(err) {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		found := false
		for _, child := range e.Unwrap() {
			if child == nil {
				continue
			}
			if !soloIntegrityCancellationOnly(child) {
				return false
			}
			found = true
		}
		return found
	case interface{ Unwrap() error }:
		return soloIntegrityCancellationOnly(e.Unwrap())
	}
	return err == context.Canceled || err == context.DeadlineExceeded
}

func soloIntegrityContextError(ctx context.Context) error {
	return soloIntegrityWorkError(ctx, ctx.Err())
}

// Preserve existing error privacy while retaining an independently classified
// internal lapse or actual caller error before constructing a safe refusal.
func soloIntegritySafeWorkError(ctx context.Context, raw, safe error) error {
	classified := soloIntegrityWorkError(ctx, raw)
	if soloIntegrityLapsed(classified) {
		return classified
	}
	if raw != nil {
		if c, _ := ctx.Value(soloIntegrityCancellationKey{}).(*soloIntegrityCancellation); c != nil {
			if callerErr := leaseParentError(c.caller); callerErr != nil {
				return callerErr
			}
		}
	}
	return safe
}

func soloIntegrityScratchError(err error) error {
	if err == nil {
		return nil
	}
	return &soloIntegrityTerminalWorkError{err}
}
