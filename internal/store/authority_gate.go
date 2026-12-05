package store

import (
	"context"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/semaphore"
)

// authorityGateWriters is the exclusive weight; every reader holds weight one.
// Readers can never reach it, so Lock waits for every current reader.
const authorityGateWriters = 1 << 30

// authorityGate fences policy mutations against guarded publication. It keeps
// sync.RWMutex's method names and blocking semantics, and adds cancellable
// acquisition. Waiters are served in arrival order: a queued writer admits no
// later reader, so a waiting writer is served after the units already holding
// the gate release it. The zero value is ready to use and starts no goroutine.
type authorityGate struct {
	once    sync.Once
	sem     *semaphore.Weighted
	waiters atomic.Int64
	mu      sync.Mutex
	// released is closed and replaced when an exclusive holder unlocks. It is a
	// latency hint only; no security decision relies on observing it.
	released chan struct{}
}

func (g *authorityGate) weighted() *semaphore.Weighted {
	g.once.Do(func() { g.sem = semaphore.NewWeighted(authorityGateWriters) })
	return g.sem
}

func (g *authorityGate) acquire(ctx context.Context, n int64) error {
	sem := g.weighted()
	if err := ctx.Err(); err != nil {
		return err
	}
	if sem.TryAcquire(n) {
		if err := ctx.Err(); err != nil {
			sem.Release(n)
			return err
		}
		return nil
	}
	g.waiters.Add(1)
	defer g.waiters.Add(-1)
	return sem.Acquire(ctx, n)
}

// Lock and RLock wait without a caller context, exactly as before; prefer the
// Context forms on request paths so cancellation releases the waiter.
func (g *authorityGate) Lock()  { _ = g.acquire(context.Background(), authorityGateWriters) }
func (g *authorityGate) RLock() { _ = g.acquire(context.Background(), 1) }

func (g *authorityGate) LockContext(ctx context.Context) error {
	return g.acquire(ctx, authorityGateWriters)
}

func (g *authorityGate) RLockContext(ctx context.Context) error { return g.acquire(ctx, 1) }

func (g *authorityGate) TryLock() bool  { return g.weighted().TryAcquire(authorityGateWriters) }
func (g *authorityGate) TryRLock() bool { return g.weighted().TryAcquire(1) }

func (g *authorityGate) RUnlock() { g.weighted().Release(1) }

func (g *authorityGate) Unlock() {
	g.weighted().Release(authorityGateWriters)
	g.mu.Lock()
	if g.released != nil {
		close(g.released)
		g.released = nil
	}
	g.mu.Unlock()
}

// Waiters counts callers currently blocked in acquisition. It is a yield hint
// sampled between units, never a fairness or security proof.
func (g *authorityGate) Waiters() int64 { return g.waiters.Load() }

// ExclusiveReleased returns a channel closed by the next exclusive Unlock. A
// caller takes the channel before its check, so a release it misses only costs
// latency: the next renewal still observes the Store itself.
func (g *authorityGate) ExclusiveReleased() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.released == nil {
		g.released = make(chan struct{})
	}
	return g.released
}
