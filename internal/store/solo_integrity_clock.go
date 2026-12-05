package store

import (
	"context"
	"sync"
	"time"
)

// soloIntegrityClock is one operation's effective wall time:
// eff = max(wall now, previous eff + monotonic time elapsed since it). It never
// moves backwards, so a backward wall step cannot re-activate an expired grant,
// and system suspend still counts through the wall clock even where Go's
// monotonic clock stops. It is scoped to one operation; it does not change the
// policy clock of anything else.
type soloIntegrityClock struct {
	mu sync.Mutex
	// read returns the wall time and a monotonic reading. Production reads
	// time.Now(); tests substitute independent wall and monotonic sources.
	read     func() (wall time.Time, monotonic time.Duration)
	eff      time.Time
	mono     time.Duration
	observed bool
}

func newSoloIntegrityClock() *soloIntegrityClock {
	origin := time.Now()
	return &soloIntegrityClock{read: func() (time.Time, time.Duration) {
		now := time.Now()
		return now, now.Sub(origin)
	}}
}

// now returns the effective wall time without a monotonic reading, as UTC.
func (c *soloIntegrityClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	wall, mono := c.read()
	wall = wall.Round(0).UTC()
	eff := wall
	if c.observed {
		if advanced := c.eff.Add(mono - c.mono); advanced.After(eff) {
			eff = advanced
		}
		if eff.Before(c.eff) {
			eff = c.eff
		}
	}
	c.eff, c.mono, c.observed = eff, mono, true
	return eff
}

// until is the remaining time before at, measured against effective time at
// the moment of arming. A caller re-reads now() on every wake.
func (c *soloIntegrityClock) until(at time.Time) time.Duration {
	return at.Sub(c.now())
}

type soloAuthorityClockKey struct{}

// soloAuthorityNow is the policy time for a decision. Inside an integrity
// operation it is that operation's effective time; elsewhere it is the wall
// clock, exactly as before.
func soloAuthorityNow(ctx context.Context) time.Time {
	if c, ok := ctx.Value(soloAuthorityClockKey{}).(*soloIntegrityClock); ok && c != nil {
		return c.now()
	}
	return time.Now().UTC()
}

func withSoloAuthorityClock(ctx context.Context, c *soloIntegrityClock) context.Context {
	return context.WithValue(ctx, soloAuthorityClockKey{}, c)
}
