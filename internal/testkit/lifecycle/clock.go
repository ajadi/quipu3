// Package lifecycle provides deterministic test-only support for lifecycle fixtures.
// It is not a runtime protocol or a persistence implementation.
package lifecycle

import (
	"sync"
	"time"
)

// Clock is the small seam used by fixture runners. Production code does not depend on it.
type Clock interface {
	Now() time.Time
}

// FixedClock is a concurrency-safe UTC clock controlled by a test.
type FixedClock struct {
	mu  sync.RWMutex
	now time.Time
}

func NewFixedClock(now time.Time) *FixedClock {
	return &FixedClock{now: now.UTC()}
}

func (c *FixedClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *FixedClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now.UTC()
}

func (c *FixedClock) Advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(by).UTC()
}
